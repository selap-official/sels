"""보안 설정 점검 (SCA, Security Configuration Assessment) — CIS 벤치마크 유사 항목.

모든 점검은 읽기 전용이다 (설정을 바꾸지 않는다). Windows 는 읽기 전용 명령(argv, shell=False, 시간 제한)을,
Linux 는 파일 읽기를 사용한다. 도구가 없거나 권한이 부족하면 상태 'error' 와 한국어 안내를 남기고 넘어간다.

명령 실행기/파일 읽기는 SCAContext 로 주입할 수 있어 테스트에서 가짜로 바꿀 수 있다.
"""
from __future__ import annotations

import glob as _glob
import json
import locale
import logging
import os
import posixpath
import re
import socket
import stat as _stat
import subprocess
import sys
import threading
import time

from .models import Alert

log = logging.getLogger("sels.sca")

PASS, FAIL, ERROR, NA = "pass", "fail", "error", "na"
ADMIN_HINT = "관리자 권한(Windows: 관리자 권한으로 실행 / Linux: root 또는 sudo)으로 SelS 를 실행하면 점검할 수 있습니다."


class CheckError(Exception):
    """점검 불가 (도구 없음/권한 부족 등). 메시지는 한국어 안내."""


class SCAContext:
    """점검에 쓰는 입출력. 테스트에서 run/read 등을 바꿔 끼운다."""

    def __init__(self, runner=None, reader=None, stat=None, exists=None, walker=None, globber=None,
                 platform: str | None = None, timeout: float = 20.0):
        self.runner = runner or self._run
        self.reader = reader or self._read
        self.stat = stat or os.lstat
        self.exists = exists or os.path.exists
        self.walker = walker or os.walk
        self.globber = globber or _glob.glob
        self.platform = platform or ("windows" if os.name == "nt" else "linux")
        self.timeout = timeout

    @staticmethod
    def _decode(b: bytes) -> str:
        for enc in ("utf-8", locale.getpreferredencoding(False) or "utf-8", "cp949"):
            try:
                return b.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return b.decode("utf-8", "replace")

    def _run(self, argv: list[str], timeout: float) -> tuple[int, str]:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(argv, capture_output=True, timeout=timeout, shell=False, creationflags=flags)
        return p.returncode, self._decode(p.stdout or b"") + self._decode(p.stderr or b"")

    @staticmethod
    def _read(path: str) -> str:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(2 * 1024 * 1024)

    # 예외를 CheckError 로 바꿔 주는 래퍼
    def run(self, argv: list[str], timeout: float | None = None) -> tuple[int, str]:
        try:
            return self.runner(argv, timeout or self.timeout)
        except FileNotFoundError:
            raise CheckError(f"'{argv[0]}' 명령을 찾을 수 없습니다.") from None
        except subprocess.TimeoutExpired:
            raise CheckError(f"'{argv[0]}' 명령이 시간 안에 끝나지 않았습니다.") from None
        except PermissionError:
            raise CheckError(f"'{argv[0]}' 실행 권한이 없습니다. " + ADMIN_HINT) from None
        except OSError as e:
            raise CheckError(f"'{argv[0]}' 실행 실패: {e}") from None

    def read(self, path: str) -> str | None:
        """파일 내용. 없으면 None, 권한 부족이면 CheckError."""
        try:
            return self.reader(path)
        except FileNotFoundError:
            return None
        except PermissionError:
            raise CheckError(f"{path} 를 읽을 권한이 없습니다. " + ADMIN_HINT) from None
        except OSError as e:
            raise CheckError(f"{path} 읽기 실패: {e}") from None


class Check:
    def __init__(self, cid, title, category, severity, platform, func, remediation):
        self.id, self.title, self.category, self.severity = cid, title, category, severity
        self.platform, self.func, self.remediation = platform, func, remediation


CHECKS: list[Check] = []


def check(cid, title, category, severity, platform, remediation):
    def deco(fn):
        CHECKS.append(Check(cid, title, category, severity, platform, fn, remediation))
        return fn
    return deco


# ================================================================ Windows 도우미
def reg_query(ctx: SCAContext, key: str, value: str):
    """레지스트리 값 (int 또는 str). 값/키가 없으면 None."""
    rc, out = ctx.run(["reg", "query", key, "/v", value])
    if rc != 0:
        low = out.lower()
        if "access is denied" in low or "액세스가 거부" in out:
            raise CheckError("레지스트리 읽기 권한이 없습니다. " + ADMIN_HINT)
        return None
    m = re.search(r"^\s*" + re.escape(value) + r"\s+(REG_\w+)\s*(.*)$", out, re.M | re.I)
    if not m:
        return None
    typ, data = m.group(1).upper(), m.group(2).strip()
    if typ in ("REG_DWORD", "REG_QWORD"):
        try:
            return int(data, 16) if data.lower().startswith("0x") else int(data)
        except ValueError:
            return None
    return data


def _ps(ctx: SCAContext, script: str) -> tuple[int, str]:
    return ctx.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=40)


def _kv_lines(out: str, keys: list[str]) -> str | None:
    for line in out.splitlines():
        s = line.strip()
        for k in keys:
            if s.lower().startswith(k.lower()):
                rest = s[len(k):].strip().lstrip(":").strip()
                return rest
    return None


ON_WORDS = ("on", "켜기", "켬", "사용", "설정")
OFF_WORDS = ("off", "끄기", "끔", "사용 안 함", "해제")
FW_PROFILES = ("DomainProfile", "StandardProfile", "PublicProfile")


def _win_firewall_registry(ctx) -> list:
    """netsh 출력(표시 언어마다 다름)을 해석하지 못할 때: 레지스트리 값으로 프로필별 켜짐 여부를 읽는다.

    그룹 정책 값이 있으면 그것이 우선한다. 읽지 못한 프로필은 None.
    """
    out = []
    for prof in FW_PROFILES:
        v = None
        for base in (r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall",
                     r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"):
            try:
                v = reg_query(ctx, base + "\\" + prof, "EnableFirewall")
            except CheckError:
                v = None
            if v is not None:
                break
        out.append(None if v is None else v == 1)
    return out


# ================================================================ Windows 점검
@check("win.firewall", "Windows 방화벽 모든 프로필 켜짐", "네트워크", 3, "windows",
       "관리자 명령 프롬프트에서: netsh advfirewall set allprofiles state on")
def win_firewall(ctx):
    rc, out = ctx.run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    states = []
    for line in out.splitlines():
        m = re.match(r"^\s*(State|상태)\s+(.+?)\s*$", line, re.I)
        if m:
            v = m.group(2).strip().lower()
            states.append(True if v in ON_WORDS else False if v in OFF_WORDS else None)
    src = "netsh"
    if rc != 0 or not states or any(s is None for s in states):
        # 표시 언어에 따라 '켜짐/꺼짐' 낱말이 달라 해석하지 못하는 경우가 있다. 모르는 낱말을 '꺼짐'으로 치면
        # 방화벽이 켜져 있는데도 취약으로 나오므로, 언어와 무관한 레지스트리 값으로 다시 확인한다.
        states, src = _win_firewall_registry(ctx), "레지스트리"
    if not states or any(s is None for s in states):
        raise CheckError("방화벽 상태를 읽지 못했습니다 (netsh 출력·레지스트리 해석 실패). " + out.strip()[:120])
    ev = f"프로필 {len(states)}개 중 켜짐 {sum(1 for s in states if s)}개 ({src} 기준)"
    return (PASS if all(states) else FAIL), ev


@check("win.smb1", "SMBv1 비활성화", "네트워크", 3, "windows",
       "관리자 PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart ; "
       "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force")
def win_smb1(ctx):
    v = reg_query(ctx, r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    if v == 0:
        return PASS, "SMB1=0 (서버 SMBv1 꺼짐)"
    if v == 1:
        return FAIL, "SMB1=1 (서버 SMBv1 켜짐)"
    rc, out = ctx.run(["sc", "query", "mrxsmb10"])
    if rc != 0 or "1060" in out:
        return PASS, "SMBv1 구성 요소(mrxsmb10)가 설치되어 있지 않음"
    return FAIL, "SMBv1 드라이버(mrxsmb10) 설치됨: " + " ".join(out.split())[:100]


@check("win.rdp_nla", "원격 데스크톱(RDP) 네트워크 수준 인증(NLA) 사용", "원격 접속", 3, "windows",
       "시스템 속성 > 원격 > '네트워크 수준 인증을 사용하여 원격 데스크톱을 실행하는 컴퓨터에서만 연결 허용' 체크. "
       "또는 관리자 명령: reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\" "
       "/v UserAuthentication /t REG_DWORD /d 1 /f")
def win_rdp_nla(ctx):
    deny = reg_query(ctx, r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    if deny == 1:
        return PASS, "원격 데스크톱 꺼짐 (fDenyTSConnections=1)"
    v = reg_query(ctx, r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                  "UserAuthentication")
    if v == 1:
        return PASS, "RDP 켜짐, NLA 사용 (UserAuthentication=1)"
    return FAIL, f"RDP 켜짐, NLA 미사용 (UserAuthentication={v})"


@check("win.uac", "사용자 계정 컨트롤(UAC) 사용", "권한", 3, "windows",
       "제어판 > 사용자 계정 > 사용자 계정 컨트롤 설정 변경에서 기본값 이상으로 설정. 또는 관리자 명령: "
       "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLUA /t REG_DWORD /d 1 /f "
       "(재부팅 필요)")
def win_uac(ctx):
    v = reg_query(ctx, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    if v is None:
        return PASS, "EnableLUA 값 없음 (기본값: 사용)"
    return (PASS if v == 1 else FAIL), f"EnableLUA={v}"


@check("win.nolmhash", "LM 해시 저장 안 함", "계정", 2, "windows",
       "관리자 명령: reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v NoLMHash /t REG_DWORD /d 1 /f "
       "후 모든 계정 비밀번호 변경")
def win_nolmhash(ctx):
    v = reg_query(ctx, r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash")
    if v is None:
        return PASS, "NoLMHash 값 없음 (Windows Vista 이후 기본값: 저장 안 함)"
    return (PASS if v == 1 else FAIL), f"NoLMHash={v}"


@check("win.autorun", "모든 드라이브 자동 실행(AutoRun) 끄기", "악성코드 방지", 2, "windows",
       "관리자 명령: reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer "
       "/v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f")
def win_autorun(ctx):
    v = reg_query(ctx, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun")
    if v is None:
        return FAIL, "NoDriveTypeAutoRun 값 없음 (일부 드라이브 자동 실행 허용)"
    return (PASS if v & 0xFF == 0xFF else FAIL), f"NoDriveTypeAutoRun=0x{v:x}"


@check("win.update", "Windows Update 서비스 사용 가능", "패치", 3, "windows",
       "관리자 명령: sc config wuauserv start= demand && sc start wuauserv  (설정 > Windows 업데이트에서 업데이트 확인)")
def win_update(ctx):
    rc, out = ctx.run(["sc", "qc", "wuauserv"])
    m = re.search(r"START_TYPE\s*:\s*(\d)", out)
    if rc != 0 or not m:
        raise CheckError("Windows Update 서비스(wuauserv) 정보를 읽지 못했습니다. " + out.strip()[:120])
    rc2, out2 = ctx.run(["sc", "query", "wuauserv"])
    sm = re.search(r"(?:STATE|상태)\s*:\s*\d+\s+(\w+)", out2)
    state = sm.group(1) if sm else "알 수 없음"
    st = int(m.group(1))
    names = {2: "자동", 3: "수동(트리거)", 4: "사용 안 함"}
    ev = f"시작 유형={names.get(st, st)}, 상태={state}"
    return (FAIL if st == 4 else PASS), ev


@check("win.defender", "Microsoft Defender 실시간 보호 켜짐", "악성코드 방지", 4, "windows",
       "Windows 보안 > 바이러스 및 위협 방지 > 설정 관리 > '실시간 보호' 켜기. "
       "또는 관리자 PowerShell: Set-MpPreference -DisableRealtimeMonitoring $false")
def win_defender(ctx):
    rc, out = _ps(ctx, "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled "
                       "| ConvertTo-Json -Compress")
    m = re.search(r"\{.*\}", out, re.S)
    if rc != 0 or not m:
        raise CheckError("Defender 상태를 읽지 못했습니다. 다른 백신을 쓰는 경우 해당 제품에서 실시간 감시가 "
                         "켜져 있는지 확인하세요.")
    try:
        d = json.loads(m.group(0))
    except ValueError:
        raise CheckError("Defender 상태 결과를 해석하지 못했습니다.") from None
    rt, av = d.get("RealTimeProtectionEnabled"), d.get("AntivirusEnabled")
    return (PASS if rt and av else FAIL), f"AntivirusEnabled={av}, RealTimeProtectionEnabled={rt}"


@check("win.guest", "Guest(게스트) 계정 비활성화", "계정", 3, "windows",
       "관리자 명령 프롬프트: net user guest /active:no")
def win_guest(ctx):
    rc, out = ctx.run(["net", "user", "guest"])
    if rc != 0:
        return NA, "Guest 계정을 찾을 수 없음 (이름이 바뀌었거나 없음)"
    v = _kv_lines(out, ["Account active", "활성 계정", "계정 활성"])
    if v is None:
        raise CheckError("net user 출력에서 계정 활성 여부를 찾지 못했습니다.")
    yes = v.lower().startswith(("yes", "예"))
    return (FAIL if yes else PASS), f"Guest 계정 활성: {v}"


def _net_accounts(ctx) -> str:
    rc, out = ctx.run(["net", "accounts"])
    if rc != 0:
        raise CheckError("net accounts 실행 실패: " + out.strip()[:120])
    return out


def _num(v: str | None) -> int | None:
    if v is None:
        return None
    m = re.search(r"\d+", v)
    if m:
        return int(m.group(0))
    if re.search(r"never|unlimited|없음|아님|무제한", v, re.I):
        return 0
    return None


@check("win.pw_minlen", "최소 비밀번호 길이 8자 이상", "계정", 2, "windows",
       "관리자 명령 프롬프트: net accounts /minpwlen:8  (도메인 환경은 그룹 정책에서 설정)")
def win_pw_minlen(ctx):
    v = _num(_kv_lines(_net_accounts(ctx), ["Minimum password length", "최소 암호 길이"]))
    if v is None:
        raise CheckError("net accounts 출력에서 최소 암호 길이를 찾지 못했습니다.")
    return (PASS if v >= 8 else FAIL), f"최소 암호 길이={v}"


@check("win.lockout", "로그인 실패 시 계정 잠금 설정", "계정", 2, "windows",
       "관리자 명령 프롬프트: net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15")
def win_lockout(ctx):
    v = _num(_kv_lines(_net_accounts(ctx), ["Lockout threshold", "잠금 임계값"]))
    if v is None:
        raise CheckError("net accounts 출력에서 잠금 임계값을 찾지 못했습니다.")
    if v == 0:
        return FAIL, "잠금 임계값 없음 (무차별 대입 무제한 허용)"
    return (PASS if v <= 10 else FAIL), f"잠금 임계값={v}회"


@check("win.audit_logon", "로그온 성공/실패 감사 정책 사용", "감사/로그", 3, "windows",
       "관리자 명령 프롬프트: auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable  "
       "(한국어 Windows: /subcategory:\"로그온\")")
def win_audit(ctx):
    rc, out = ctx.run(["auditpol", "/get", "/category:*"])
    # 정상 출력에도 'Privilege Use / 권한 사용' 범주가 들어 있으므로 낱말로 권한 오류를 판단하면 안 된다
    if rc != 0 or "0x00000522" in out:
        raise CheckError("감사 정책 조회에는 관리자 권한이 필요합니다. " + ADMIN_HINT)
    logon = None
    no_audit = 0
    for line in out.splitlines():
        s = line.strip()
        if re.search(r"No Auditing|감사 안 함", s):
            no_audit += 1
        if re.match(r"^(Logon|로그온)\s{2,}", s):
            logon = re.split(r"\s{2,}", s, maxsplit=1)[1] if re.search(r"\s{2,}", s) else ""
    if logon is None:
        raise CheckError("auditpol 출력에서 '로그온' 하위 범주를 찾지 못했습니다.")
    ok = bool(re.search(r"Success|성공", logon)) and bool(re.search(r"Failure|실패", logon))
    return (PASS if ok else FAIL), f"로그온 감사={logon}, '감사 안 함' 하위 범주 {no_audit}개"


@check("win.ps_logging", "PowerShell 스크립트 블록 로깅 사용", "감사/로그", 2, "windows",
       "관리자 명령: reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging "
       "/v EnableScriptBlockLogging /t REG_DWORD /d 1 /f  (또는 그룹 정책 > 관리 템플릿 > Windows PowerShell)")
def win_ps_logging(ctx):
    v = reg_query(ctx, r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                  "EnableScriptBlockLogging")
    return (PASS if v == 1 else FAIL), f"EnableScriptBlockLogging={v}"


# ================================================================ Linux 도우미
def sshd_options(ctx, path="/etc/ssh/sshd_config", _depth=0) -> dict | None:
    """sshd 설정의 유효 값 (첫 번째 값 우선, Match 블록 이후는 무시). 파일이 없으면 None."""
    text = ctx.read(path)
    if text is None:
        return None
    opts: dict = {}
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        # OpenSSH 는 'Key Value' 뿐 아니라 'Key=Value', 'Key = Value', 따옴표로 감싼 값도 받는다
        m = re.match(r"^([A-Za-z0-9_]+)(?:\s*=\s*|\s+)(.*)$", s)
        if m:
            key, val = m.group(1).lower(), m.group(2).strip()
        else:
            key, val = s.lower(), ""
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1].strip()
        if key == "match":
            break
        if key == "include" and _depth < 3:
            for pat in val.split():
                if not pat.startswith("/"):
                    pat = "/etc/ssh/" + pat
                for p in sorted(ctx.globber(pat)):
                    sub = sshd_options(ctx, p, _depth + 1) or {}
                    for k, v in sub.items():
                        opts.setdefault(k, v)
            continue
        opts.setdefault(key, val)
    return opts


# ================================================================ Linux 점검
@check("ssh.root_login", "SSH root 직접 로그인 차단", "원격 접속", 3, "linux",
       "/etc/ssh/sshd_config 에 'PermitRootLogin no' 설정 후: sudo systemctl reload sshd")
def ssh_root(ctx):
    o = sshd_options(ctx)
    if o is None:
        return NA, "sshd_config 없음 (SSH 서버 미설치)"
    v = o.get("permitrootlogin", "prohibit-password(기본값)")
    return (FAIL if v.lower() == "yes" else PASS), f"PermitRootLogin {v}"


@check("ssh.password_auth", "SSH 비밀번호 로그인 끄기 (키 인증만 허용)", "원격 접속", 2, "linux",
       "SSH 키 등록을 확인한 뒤 /etc/ssh/sshd_config 에 'PasswordAuthentication no' 설정 후: "
       "sudo systemctl reload sshd")
def ssh_password(ctx):
    o = sshd_options(ctx)
    if o is None:
        return NA, "sshd_config 없음 (SSH 서버 미설치)"
    v = o.get("passwordauthentication", "yes(기본값)")
    if v.lower() != "no":
        return FAIL, f"PasswordAuthentication {v}"
    # PasswordAuthentication no 여도 UsePAM yes + 키보드 대화형 인증이 켜져 있으면 PAM 을 거쳐 비밀번호로 로그인된다
    kbd = o.get("kbdinteractiveauthentication", o.get("challengeresponseauthentication"))
    pam = o.get("usepam", "no")
    if pam.lower() == "yes" and (kbd is None or kbd.lower() != "no"):
        shown = kbd if kbd is not None else "yes(기본값)"
        return FAIL, (f"PasswordAuthentication no 이지만 UsePAM yes + KbdInteractiveAuthentication {shown} 이라 "
                      "비밀번호 로그인이 여전히 가능합니다 (KbdInteractiveAuthentication no 설정 필요)")
    return PASS, f"PasswordAuthentication {v}"


@check("ssh.protocol", "SSH 프로토콜 1 사용 안 함", "원격 접속", 3, "linux",
       "/etc/ssh/sshd_config 의 'Protocol' 줄을 삭제하거나 'Protocol 2' 로 설정 후: sudo systemctl reload sshd")
def ssh_protocol(ctx):
    o = sshd_options(ctx)
    if o is None:
        return NA, "sshd_config 없음 (SSH 서버 미설치)"
    v = o.get("protocol")
    if v is None:
        return PASS, "Protocol 지정 없음 (최신 OpenSSH 는 2만 지원)"
    return (FAIL if "1" in v.replace(" ", "").split(",") else PASS), f"Protocol {v}"


@check("linux.pass_max_days", "비밀번호 최대 사용 기간 90일 이하", "계정", 1, "linux",
       "/etc/login.defs 에 'PASS_MAX_DAYS 90' 설정, 기존 계정은: sudo chage --maxdays 90 <계정>")
def pass_max_days(ctx):
    text = ctx.read("/etc/login.defs")
    if text is None:
        return NA, "/etc/login.defs 없음"
    m = re.search(r"^\s*PASS_MAX_DAYS\s+(-?\d+)", text, re.M)
    if not m:
        return FAIL, "PASS_MAX_DAYS 설정 없음"
    v = int(m.group(1))
    return (PASS if 0 < v <= 90 else FAIL), f"PASS_MAX_DAYS {v}"


@check("linux.etc_world_writable", "/etc 안에 누구나 쓸 수 있는 파일 없음", "파일 권한", 3, "linux",
       "찾은 파일의 쓰기 권한 제거: sudo chmod o-w <파일>  (확인: sudo find /etc -xdev -type f -perm -0002)")
def etc_world_writable(ctx, root="/etc", limit=5000):
    if not ctx.exists(root):
        return NA, f"{root} 없음"
    found, n = [], 0
    for d, dirs, files in ctx.walker(root):
        for f in files:
            n += 1
            if n > limit:
                break
            p = posixpath.join(d, f)
            try:
                st = ctx.stat(p)
            except OSError:
                continue
            if _stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                found.append(p)
        if n > limit:
            break
    ev = f"검사 파일 {min(n, limit)}개" + (" (상한 도달)" if n > limit else "")
    if found:
        return FAIL, ev + ", 누구나 쓰기 가능: " + ", ".join(found[:10])
    return PASS, ev


# SelS 가 스스로 만드는 nft 테이블. 차단 목록에 오른 주소만 버리고 기본 정책은 accept 이므로
# '들어오는 연결을 거르는 방화벽'이 아니다. (격리 테이블은 격리 중에만 잠깐 있는 것이라 역시 세지 않는다.)
NFT_OWN_TABLES = frozenset({("inet", "sels"), ("inet", "sels_agent"), ("inet", "sels_isolate")})
_NFT_QUOTED = re.compile(r'"(?:\\.|[^"\\])*"')


def _nft_string_end(text: str, i: int) -> int:
    """i 에서 시작하는 따옴표 글의 닫는 따옴표 위치. \" 는 글의 일부다. 글은 줄을 넘지 않는다.

    닫는 따옴표가 그 줄에 없으면 줄 끝 바로 앞을 돌려준다. (예전에는 파일 끝까지 글로 삼아, 따옴표 하나가
    어긋나면 그 뒤의 진짜 규칙이 모두 사라졌다.)
    """
    n = len(text)
    k = i + 1
    while k < n:
        ch = text[k]
        if ch == "\\" and k + 1 < n and text[k + 1] != "\n":
            k += 2
            continue
        if ch == '"':
            return k
        if ch == "\n":
            return k - 1
        k += 1
    return n - 1


def _nft_parse(ruleset: str):
    """nft 규칙 글을 ({(family, table): {chain: [문장, ...]}}, 꺼져 있는(dormant) 테이블 키 집합) 으로 나눈다.

    중괄호 깊이를 따라간다. 테이블 안의 set/map/flowtable 블록(과 그 안의 elements = { … })이 닫힐 때
    테이블이 끝난 것으로 보면, set 을 먼저 적고 chain 을 뒤에 적는 흔한 꼴(firewalld, 배포판 기본 규칙)에서
    체인을 통째로 놓친다. 한 줄에 다 적은 꼴(table … { chain … { …; } })도 같은 방식으로 읽는다.
    문장은 줄바꿈과 ';' 로 나눈다. 규칙 안의 { 22, 80 } 같은 이름 없는 집합은 그 문장의 일부로 둔다.
    따옴표 안의 글자(comment "…", log prefix "…")는 구조로 해석하지 않는다. '#' 부터 줄 끝까지는 주석이다.
    """
    tables: dict = {}
    dormant: set = set()
    stack: list = []          # 열려 있는 블록: ("table", 키) / ("chain", 이름) / ("other", None) / ("inline", None)
    buf: list = []
    table = chain = None

    def flush():
        text = "".join(buf).strip()
        buf.clear()
        if not text or not stack:
            return
        if chain is not None and stack[-1][0] == "chain":
            tables[table][chain].append(text)
        elif stack[-1][0] == "table" and re.match(r"^flags\b.*\bdormant\b", text):
            dormant.add(table)    # 'flags dormant': 테이블이 있어도 그 규칙은 적용되지 않는다

    i, n = 0, len(ruleset)
    while i < n:
        c = ruleset[i]
        top = stack[-1][0] if stack else None
        if c == '"':
            k = _nft_string_end(ruleset, i)
            buf.append('""')      # 글의 내용은 판정에 쓰지 않는다 (설명 글 속의 'drop' 은 규칙이 아니다)
            i = k + 1
            continue
        if c == "#":              # 줄 끝까지 주석 (이름 없는 집합 { … } 안에서도)
            k = ruleset.find("\n", i)
            i = n if k < 0 else k
            continue
        if c == "{":
            head = "".join(buf).strip()
            if top == "chain" or top == "inline":
                stack.append(("inline", None))
                buf.append(" { ")
            else:
                buf.clear()
                mt = re.match(r"^table\s+(\S+)\s+(\S+)$", head) if top is None else None
                mc = re.match(r"^chain\s+(\S+)$", head) if top == "table" else None
                if mt:
                    table = (mt.group(1), mt.group(2))
                    tables.setdefault(table, {})
                    stack.append(("table", table))
                elif mc:
                    chain = mc.group(1)
                    tables[table].setdefault(chain, [])
                    stack.append(("chain", chain))
                else:
                    stack.append(("other", None))
        elif c == "}":
            if top == "inline":
                buf.append(" } ")
                stack.pop()
            else:
                flush()
                if stack:
                    kind = stack.pop()[0]
                    if kind == "chain":
                        chain = None
                    elif kind == "table":
                        table = chain = None
        elif c in "\n;":
            if top == "inline":
                buf.append(" ")
            else:
                flush()
        else:
            buf.append(c)
        i += 1
    return tables, dormant


def _nft_chains(ruleset: str) -> dict:
    """nft 규칙 글을 {(family, table): {chain: [문장, ...]}} 로 나눈다 (자세한 것은 _nft_parse)."""
    return _nft_parse(ruleset)[0]


_NFT_DENY, _NFT_ACCEPT, _NFT_CONTINUE = "deny", "accept", "continue"
_NFT_LOG_OPTS = frozenset({"prefix", "level", "group", "snaplen", "queue-threshold"})
_NFT_LOG_FLAGS = frozenset({"all", "tcp", "ip", "skuid", "ether", "options", "sequence", "sequence,options"})
_NFT_NOT_LO = re.compile(r'^(?:meta\s+)?(?:iif|iifname)\s+!=\s+(?:"")?(?:lo)?\s+')


def _nft_rule_verdict(stmt: str):
    """조건 없이 모든 패킷에 적용되는 규칙이면 (판정, 대상 체인) 을, 조건이 붙은 규칙이면 None 을 돌려준다.

    판정: drop / reject / accept / jump / goto / return. 세기(counter)·기록(log)·설명(comment)은 조건이 아니다.
    '루프백이 아닌 인터페이스로 들어온 것 전부'(iifname != "lo")는 바깥에서 들어오는 연결 전부이므로
    조건 없는 것과 같이 본다. 그 밖의 조건(주소, 포트, 상태, 속도 제한 …)이 하나라도 있으면 None 이다.
    이름에 drop/reject 가 들어간 체인·집합(jump log-drop, @no-drop)은 낱말 단위로 읽으므로 판정으로 세지 않는다.
    """
    text = _NFT_QUOTED.sub('""', stmt).strip()
    m = _NFT_NOT_LO.match(text + " ")
    if m and ('""' in m.group(0) or " lo " in m.group(0)):   # iifname != "lo" / iif != lo
        text = (text + " ")[m.end():]
    tok = text.split()
    i, n = 0, len(tok)
    while i < n:
        t = tok[i]
        if t == "counter":
            i += 1
            if i + 3 < n and tok[i] == "packets" and tok[i + 2] == "bytes":
                i += 4
            elif i + 1 < n and tok[i] == "name":
                i += 2
        elif t == "log":
            i += 1
            while i < n:
                if tok[i] in _NFT_LOG_OPTS:
                    i += 2
                elif tok[i] == "flags":
                    i += 1
                    while i < n and tok[i] in _NFT_LOG_FLAGS:
                        i += 1
                else:
                    break
        elif t == "comment":
            i += 2
        else:
            break
    if i >= n:
        return None
    t = tok[i]
    if t == "drop":
        return ("drop", None) if all(x in ("comment", '""') for x in tok[i + 1:]) else None
    if t == "reject":
        return "reject", None           # 뒤의 'with icmp …' 는 거절 방식일 뿐이다
    if t == "xt" and i + 2 < n and tok[i + 1] == "target":      # iptables-nft 가 옮기지 못한 대상: xt target "REJECT"
        name = tok[i + 2].strip('"').upper()
        if name in ("DROP", "REJECT") or (name == "" and re.search(r'xt\s+target\s+"(?:DROP|REJECT)"', stmt)):
            return "reject", None
        return None
    if t in ("accept", "return"):
        return (t, None) if all(x in ("comment", '""') for x in tok[i + 1:]) else None
    if t in ("jump", "goto") and i + 1 < n:
        return t, tok[i + 1].strip(",{}")
    return None


def _nft_chain_result(chains: dict, name: str, path: tuple = ()) -> str:
    """체인을 처음부터 따라가, 조건에 걸리지 않은 패킷이 끝에 어떻게 되는지 본다: deny / accept / continue.

    조건이 붙은 규칙은 건너뛴다 (특정 주소·포트만 버리거나 받는 것은 기본 태도가 아니다).
    jump 는 갔다가 돌아오고, goto 는 돌아오지 않는다(그 체인이 끝나면 이 체인을 부른 곳으로 돌아간다).
    """
    if name in path or name not in chains or len(path) > 64:
        return _NFT_CONTINUE
    path = path + (name,)
    for stmt in chains[name]:
        if re.search(r"\bhook\s+\w+", stmt) or re.match(r"^(?:policy|type)\s", stmt):
            continue
        v = _nft_rule_verdict(stmt)
        if v is None:
            continue
        kind, target = v
        if kind in ("drop", "reject"):
            return _NFT_DENY
        if kind == "accept":
            return _NFT_ACCEPT
        if kind == "return":
            return _NFT_CONTINUE
        r = _nft_chain_result(chains, target, path)
        if kind == "goto" or r != _NFT_CONTINUE:
            return r
    return _NFT_CONTINUE


def nft_input_filtered(ruleset: str) -> bool:
    """nft 규칙에서 '들어오는 연결(input 훅)'을 기본적으로 막고 있는지 본다.

    양호는 '허용한 것 말고는 막는다'는 태도가 있을 때만이다. input 훅의 filter 체인에서
      - 기본 정책이 drop 이거나 (policy drop), 또는
      - 조건에 걸리지 않은 패킷이 끝에 조건 없는 drop/reject 를 만난다 (jump/goto 를 따라가서 본다).
    그리고 그 앞에 조건 없는 accept 가 없어야 한다 (policy drop 이어도 첫 줄이 accept 면 전부 허용이다).

    drop 이 어딘가에 있기만 하면 양호로 보던 것을 고친 것이다:
      - Docker 만 설치된 서버는 FORWARD 체인에 drop 이 있지만 INPUT 은 전부 허용이다.
      - 차단 목록의 주소 몇 개만 버리는 규칙(iptables 의 SELS 체인, INPUT 의 주소 하나짜리 차단)은
        나머지를 전부 받으므로 방화벽이 없는 것과 같다.
      - 이름에 drop/reject 가 들어간 체인·집합(jump log-drop, @no-drop, 빈 ufw-reject-input)은 규칙이 아니다.
      - 'flags dormant' 로 꺼 둔 테이블의 규칙은 적용되지 않는다.
    SelS 자신의 테이블(NFT_OWN_TABLES)은 세지 않는다. ip / ip6 / inet 테이블만 본다.
    """
    tables, dormant = _nft_parse(ruleset or "")
    for key, chains in tables.items():
        if key in NFT_OWN_TABLES or key in dormant or key[0] not in ("ip", "ip6", "inet"):
            continue
        for name, body in chains.items():
            hook = next((x for x in body if re.search(r"\bhook\s+input\b", x)), None)
            if hook is None or re.search(r"\btype\s+(?:nat|route)\b", hook):
                continue
            policy_drop = any(re.search(r"(?:^|\s)policy\s+drop\b", x) for x in body
                              if re.search(r"\bhook\s+\w+", x) or re.match(r"^policy\s", x))
            r = _nft_chain_result(chains, name)
            if r == _NFT_DENY or (r == _NFT_CONTINUE and policy_drop):
                return True
    return False


@check("linux.firewall", "호스트 방화벽 사용 (ufw/firewalld/nftables)", "네트워크", 3, "linux",
       "Ubuntu/Debian: sudo ufw allow OpenSSH && sudo ufw enable  /  RHEL 계열: sudo systemctl enable --now firewalld")
def linux_firewall(ctx):
    tried, errors = [], []
    probes = [
        (["ufw", "status"], lambda rc, o: re.search(r"Status:\s*active|상태:\s*활성", o) is not None),
        (["firewall-cmd", "--state"], lambda rc, o: rc == 0 and "running" in o),
        (["nft", "list", "ruleset"], lambda rc, o: rc == 0 and nft_input_filtered(o)),
    ]
    for argv, ok in probes:
        try:
            rc, out = ctx.run(argv, timeout=10)
        except CheckError as e:
            errors.append(str(e))
            continue
        low = out.lower()
        if "root" in low and ("need" in low or "must" in low) or "permission denied" in low \
                or "operation not permitted" in low:
            errors.append(f"{argv[0]}: 권한 부족")
            continue
        if ok(rc, out):
            return PASS, f"{argv[0]} 활성"
        tried.append(argv[0])
    if tried:
        return FAIL, "비활성: " + ", ".join(tried)
    if any("권한" in e for e in errors):
        raise CheckError("방화벽 상태 확인에 권한이 부족합니다. " + ADMIN_HINT)
    raise CheckError("ufw/firewall-cmd/nft 명령을 찾지 못했습니다. 방화벽 도구를 설치하세요.")


@check("linux.auto_updates", "보안 업데이트 자동 설치", "패치", 2, "linux",
       "Ubuntu/Debian: sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades  /  "
       "RHEL 계열: sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer")
def auto_updates(ctx):
    if ctx.exists("/etc/apt"):
        text = ""
        # apt 는 파일 이름 순서로 읽고 나중 값이 이긴다
        for p in ("/etc/apt/apt.conf.d/10periodic", "/etc/apt/apt.conf.d/20auto-upgrades",
                  "/etc/apt/apt.conf.d/50unattended-upgrades"):
            text += (ctx.read(p) or "") + "\n"
        # 줄 맨 앞에서만 찾는다 ('// APT::Periodic::...' 처럼 주석 처리된 줄을 설정으로 보지 않게)
        found = re.findall(r'^\s*APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text, re.M)
        if found and found[-1] != "0":
            return PASS, 'APT::Periodic::Unattended-Upgrade "' + found[-1] + '"'
        return FAIL, "unattended-upgrades 미설정" + (' (값 "0")' if found else "")
    if ctx.exists("/etc/dnf") or ctx.exists("/etc/yum.conf"):
        for p in ("/etc/dnf/automatic.conf", "/etc/yum/yum-cron.conf"):
            text = ctx.read(p)
            if text and re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)", text, re.M | re.I):
                return PASS, f"{p}: apply_updates=yes"
        return FAIL, "dnf-automatic/yum-cron 미설정"
    return NA, "apt/dnf 를 쓰지 않는 배포판"


@check("linux.auditd", "auditd(감사 데몬) 설치", "감사/로그", 2, "linux",
       "Ubuntu/Debian: sudo apt install auditd && sudo systemctl enable --now auditd  /  "
       "RHEL 계열: sudo dnf install audit && sudo systemctl enable --now auditd")
def auditd(ctx):
    for p in ("/sbin/auditd", "/usr/sbin/auditd", "/usr/bin/auditd"):
        if ctx.exists(p):
            return PASS, f"{p} 존재"
    return FAIL, "auditd 실행 파일 없음"


@check("linux.shadow_perms", "/etc/shadow 권한 640 이하", "파일 권한", 4, "linux",
       "sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow  (RHEL 계열: chmod 000)")
def shadow_perms(ctx):
    try:
        st = ctx.stat("/etc/shadow")
    except FileNotFoundError:
        return NA, "/etc/shadow 없음"
    except OSError as e:
        raise CheckError(f"/etc/shadow 정보를 읽지 못했습니다: {e}") from None
    mode = _stat.S_IMODE(st.st_mode)
    return (PASS if mode & 0o137 == 0 else FAIL), f"권한 {oct(mode)}"


@check("linux.empty_password", "비밀번호 없는 계정 없음", "계정", 4, "linux",
       "해당 계정 잠금: sudo passwd -l <계정>  또는 비밀번호 설정: sudo passwd <계정>")
def empty_password(ctx):
    try:
        text = ctx.read("/etc/shadow")
    except CheckError:
        return NA, "/etc/shadow 를 읽을 권한이 없어 건너뜀 (root 로 실행하면 점검됨)"
    if text is None:
        return NA, "/etc/shadow 없음"
    empty = [ln.split(":")[0] for ln in text.splitlines() if ln.count(":") >= 2 and ln.split(":")[1] == ""]
    if empty:
        return FAIL, "비밀번호 없는 계정: " + ", ".join(empty[:10])
    return PASS, "비밀번호 없는 계정 없음"


# ================================================================ 실행/점수
def run_checks(ctx: SCAContext | None = None, only: list[str] | None = None) -> list[dict]:
    ctx = ctx or SCAContext()
    out = []
    for c in CHECKS:
        if c.platform != ctx.platform or (only and c.id not in only):
            continue
        try:
            status, evidence = c.func(ctx)
        except CheckError as e:
            status, evidence = ERROR, str(e)
        except Exception as e:  # noqa: BLE001  점검 하나가 실패해도 계속
            log.debug("SCA %s 예외", c.id, exc_info=True)
            status, evidence = ERROR, f"점검 중 오류: {type(e).__name__}: {e}"
        out.append({"id": c.id, "title": c.title, "category": c.category, "severity": c.severity,
                    "status": status, "evidence": str(evidence)[:500], "remediation": c.remediation})
    return out


def score(results: list[dict]) -> int | None:
    """심각도 가중 통과율(0~100). 판정 가능한 항목이 없으면 None."""
    judged = [r for r in results if r["status"] in (PASS, FAIL)]
    if not judged:
        return None
    total = sum(r["severity"] for r in judged)
    return round(100 * sum(r["severity"] for r in judged if r["status"] == PASS) / total)


SCHEMA = """
CREATE TABLE IF NOT EXISTS sca_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, platform TEXT, score INTEGER,
  passed INTEGER, failed INTEGER, errors INTEGER, na INTEGER);
CREATE TABLE IF NOT EXISTS sca_results(
  run_id INTEGER, check_id TEXT, title TEXT, category TEXT, severity INTEGER, status TEXT,
  evidence TEXT, remediation TEXT, PRIMARY KEY(run_id, check_id));
"""


class SCARunner:
    """주기적으로 점검을 실행하고 결과를 저장한다. 통과하던 항목이 실패로 바뀌면(또는 첫 실행에서
    심각도 3 이상 실패) engine.raise_alert 로 경보를 올린다."""

    def __init__(self, conn, lock, engine=None, interval_hours: float = 24, ctx: SCAContext | None = None,
                 keep_runs: int = 60, clock=time.time, first_delay: float = 60):
        self.conn, self.lock, self.engine = conn, lock, engine
        self.interval = max(0.1, float(interval_hours)) * 3600
        self.ctx = ctx or SCAContext()
        self.keep_runs, self.clock, self.first_delay = keep_runs, clock, first_delay
        self.host = socket.gethostname()
        self._run_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.running = False
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def start(self):
        if self._thread:
            return
        self._thread = threading.Thread(target=self._loop, name="sca", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(self.first_delay):
            return
        while not self._stop.is_set():
            try:
                self.run()
            except Exception as e:  # noqa: BLE001
                log.exception("SCA 실행 오류: %s", e)
            self._stop.wait(self.interval)

    def _previous(self) -> dict:
        with self.lock:
            rows = self.conn.execute(
                "SELECT check_id, status FROM sca_results WHERE run_id=(SELECT MAX(id) FROM sca_runs)").fetchall()
        return {r[0]: r[1] for r in rows}

    def run(self) -> dict:
        """점검을 한 번 실행하고 저장한다. 이미 실행 중이면 그 결과를 기다리지 않고 최신 결과를 돌려준다."""
        if not self._run_lock.acquire(blocking=False):
            return self.latest() or {}
        try:
            self.running = True
            prev = self._previous()
            results = run_checks(self.ctx)
            sc = score(results)
            cnt = {s: sum(1 for r in results if r["status"] == s) for s in (PASS, FAIL, ERROR, NA)}
            ts = self.clock()
            with self.lock:
                cur = self.conn.execute(
                    "INSERT INTO sca_runs(ts,platform,score,passed,failed,errors,na) VALUES(?,?,?,?,?,?,?)",
                    (ts, self.ctx.platform, sc, cnt[PASS], cnt[FAIL], cnt[ERROR], cnt[NA]))
                rid = cur.lastrowid
                self.conn.executemany(
                    "INSERT INTO sca_results(run_id,check_id,title,category,severity,status,evidence,remediation) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    [(rid, r["id"], r["title"], r["category"], r["severity"], r["status"], r["evidence"],
                      r["remediation"]) for r in results])
                old = self.conn.execute("SELECT id FROM sca_runs ORDER BY id DESC LIMIT -1 OFFSET ?",
                                        (self.keep_runs,)).fetchall()
                for (oid,) in old:
                    self.conn.execute("DELETE FROM sca_results WHERE run_id=?", (oid,))
                    self.conn.execute("DELETE FROM sca_runs WHERE id=?", (oid,))
                self.conn.commit()
            self._alerts(results, prev)
            return {"id": rid, "ts": ts, "platform": self.ctx.platform, "score": sc, "counts": cnt,
                    "results": results}
        finally:
            self.running = False
            self._run_lock.release()

    def _alerts(self, results, prev):
        if self.engine is None:
            return
        for r in results:
            if r["status"] != FAIL:
                continue
            p = prev.get(r["id"])
            # 지난번에 '확인 불가'(권한 부족 등)였던 항목이 이번에 실패로 확인된 것도 처음 본 실패와 같이 다룬다
            if p == PASS or (p in (None, ERROR, NA) and r["severity"] >= 3):
                why = "이전 점검에서는 통과했지만 이번에 실패했습니다." if p == PASS else "보안 설정 점검에서 실패했습니다."
                a = Alert(rule_id=f"sca.{r['id']}", title=f"보안 설정 미흡: {r['title']}", severity=r["severity"],
                          category="misconfiguration", mitre="", src_ip=None, user=None, host=self.host,
                          source="sca", description=f"{why} 근거: {r['evidence']} / 조치 방법: {r['remediation']}",
                          samples=[{"check": r["id"], "evidence": r["evidence"], "previous": p}])
                try:
                    self.engine.raise_alert(a)
                except Exception as e:  # noqa: BLE001
                    log.warning("SCA 경보 전달 실패: %s", e)

    def latest(self) -> dict | None:
        with self.lock:
            run = self.conn.execute("SELECT id,ts,platform,score,passed,failed,errors,na FROM sca_runs "
                                    "ORDER BY id DESC LIMIT 1").fetchone()
            if not run:
                return None
            rows = self.conn.execute(
                "SELECT check_id,title,category,severity,status,evidence,remediation FROM sca_results "
                "WHERE run_id=? ORDER BY severity DESC, check_id", (run[0],)).fetchall()
        return {"id": run[0], "ts": run[1], "platform": run[2], "score": run[3],
                "counts": {PASS: run[4], FAIL: run[5], ERROR: run[6], NA: run[7]}, "running": self.running,
                "results": [{"id": r[0], "title": r[1], "category": r[2], "severity": r[3], "status": r[4],
                             "evidence": r[5], "remediation": r[6]} for r in rows]}

    def history(self, limit: int = 30) -> list[dict]:
        with self.lock:
            rows = self.conn.execute("SELECT id,ts,score,passed,failed,errors,na FROM sca_runs "
                                     "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"id": r[0], "ts": r[1], "score": r[2], "passed": r[3], "failed": r[4], "errors": r[5],
                 "na": r[6]} for r in rows]


if __name__ == "__main__":  # python -m sels.sca  → 현재 PC 점검 결과 출력
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    res = run_checks()
    for r in res:
        print(f"[{r['status']:5}] {r['id']:24} {r['title']} — {r['evidence']}")
    print("점수:", score(res))
