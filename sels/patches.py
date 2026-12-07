"""패치·취약 버전 점검.

- 운영체제 지원 종료(EoS): 지원이 끝난 OS 는 보안 패치가 더 나오지 않는다. (아래 표는 2026-12 기준)
- 밀린 업데이트: Windows Update 미설치 항목(보안/중요), 마지막 업데이트 날짜 / 리눅스 apt·dnf·yum 업그레이드 대기, 재부팅 필요 여부
- 널리 악용된 취약 버전: OpenSSH, sudo, Apache, nginx, PHP, OpenSSL, Log4j, MySQL, Exim, Samba
  (배포판 패키지는 버전 번호를 그대로 두고 보안 패치만 덧붙이는 경우가 많아, 배포판 빌드로 보이면 '확인 필요'로 표시한다)

결과는 보안 설정 점검(SCA)과 같은 모양: status pass | fail | review | na, severity 1~4, 조치 방법.
'심각' fail 은 하루 한 번 경보로 올린다.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import os
import platform
import re
import socket
import subprocess
import threading
import time
from datetime import date, datetime

from .models import Alert

from fastapi import Request

log = logging.getLogger("sels.patches")
TODAY_NOTE = "2026-12 기준 지원 종료표"

# ---------------------------------------------------------------------- 지원 종료표
# Windows: (조건, 이름, 종료일). 클라이언트/서버는 ProductName·InstallationType 으로 구분
WIN_CLIENT_BUILDS = [  # (최소 빌드, 이름, Home/Pro 종료일)
    (26200, "Windows 11 25H2", date(2027, 10, 12)),
    (26100, "Windows 11 24H2", date(2026, 10, 13)),
    (22631, "Windows 11 23H2", date(2025, 11, 11)),
    (22621, "Windows 11 22H2", date(2024, 10, 8)),
    (22000, "Windows 11 21H2", date(2023, 10, 10)),
    (19045, "Windows 10 22H2", date(2025, 10, 14)),
    (10240, "Windows 10 (22H2 이전)", date(2023, 6, 13)),
    (9600, "Windows 8.1", date(2023, 1, 10)),
    (9200, "Windows 8", date(2016, 1, 12)),
    (7600, "Windows 7", date(2020, 1, 14)),
    (0, "Windows Vista 이하", date(2017, 4, 11)),
]
WIN_LTSC = {17763: ("Windows 10 LTSC 2019", date(2029, 1, 9)), 19044: ("Windows 10 LTSC 2021", date(2027, 1, 12)),
            14393: ("Windows 10 LTSB 2016", date(2026, 10, 13)), 26100: ("Windows 11 LTSC 2024", date(2029, 10, 9))}
WIN_SERVER_BUILDS = [
    (26100, "Windows Server 2025", date(2034, 11, 10)),
    (20348, "Windows Server 2022", date(2031, 10, 14)),
    (17763, "Windows Server 2019", date(2029, 1, 9)),
    (14393, "Windows Server 2016", date(2027, 1, 12)),
    (9600, "Windows Server 2012 R2", date(2023, 10, 10)),
    (9200, "Windows Server 2012", date(2023, 10, 10)),
    (7600, "Windows Server 2008 R2", date(2020, 1, 14)),
    (0, "Windows Server 2008 이하", date(2020, 1, 14)),
]
# 리눅스: (ID, VERSION_ID 앞부분) -> 종료일 (무상 보안 지원 기준, 유료 ESM/ELS 제외)
LINUX_EOL = {
    ("ubuntu", "14.04"): date(2019, 4, 30), ("ubuntu", "16.04"): date(2021, 4, 30),
    ("ubuntu", "18.04"): date(2023, 5, 31), ("ubuntu", "20.04"): date(2025, 5, 31),
    ("ubuntu", "22.04"): date(2027, 6, 1), ("ubuntu", "24.04"): date(2029, 5, 31),
    ("debian", "8"): date(2020, 6, 30), ("debian", "9"): date(2022, 6, 30), ("debian", "10"): date(2024, 6, 30),
    ("debian", "11"): date(2026, 8, 31), ("debian", "12"): date(2028, 6, 30), ("debian", "13"): date(2030, 6, 30),
    ("centos", "6"): date(2020, 11, 30), ("centos", "7"): date(2024, 6, 30), ("centos", "8"): date(2021, 12, 31),
    ("rhel", "7"): date(2024, 6, 30), ("rhel", "8"): date(2029, 5, 31), ("rhel", "9"): date(2032, 5, 31),
    ("rocky", "8"): date(2029, 5, 31), ("rocky", "9"): date(2032, 5, 31),
    ("almalinux", "8"): date(2029, 3, 1), ("almalinux", "9"): date(2032, 5, 31),
    ("amzn", "2"): date(2026, 6, 30), ("amzn", "2023"): date(2029, 6, 30),
}

# ---------------------------------------------------------------------- 취약 버전표 (확실한 것만)
# kind: "range" = [lo, hi) 이면 취약, "eol" = hi 미만이면 지원 종료
VULN_TABLE = [
    {"id": "openssh_regresshion", "name": "OpenSSH", "cmd": [["ssh", "-V"]], "rx": r"OpenSSH_([\d.]+p?\d*)",
     "ranges": [("8.5p1", "9.8p1")], "severity": 4, "cve": "CVE-2024-6387 (regreSSHion, 원격 root 코드 실행)",
     "fix": "OpenSSH 9.8p1 이상(또는 배포판 보안 업데이트)으로 업데이트하세요. 당장 어렵다면 sshd_config 에 LoginGraceTime 0 을 넣고 SSH 를 외부에 열지 마세요."},
    {"id": "sudo_baron", "name": "sudo", "cmd": [["sudo", "-V"]], "rx": r"Sudo version ([\d.]+p?\d*)",
     "ranges": [("1.8.2", "1.8.31p3"), ("1.9.0", "1.9.5p2")], "severity": 4,
     "cve": "CVE-2021-3156 (Baron Samedit, 일반 사용자가 root 획득)",
     "fix": "sudo 를 1.9.5p2 이상(또는 배포판 보안 업데이트)으로 업데이트하세요."},
    {"id": "sudo_chroot", "name": "sudo", "cmd": [["sudo", "-V"]], "rx": r"Sudo version ([\d.]+p?\d*)",
     "ranges": [("1.9.14", "1.9.17p1")], "severity": 4, "cve": "CVE-2025-32463 (chroot 옵션으로 root 획득)",
     "fix": "sudo 를 1.9.17p1 이상으로 업데이트하세요."},
    {"id": "apache_traversal", "name": "Apache httpd", "cmd": [["apache2", "-v"], ["httpd", "-v"]],
     "rx": r"Apache/([\d.]+)", "ranges": [("2.4.49", "2.4.51")], "severity": 4,
     "cve": "CVE-2021-41773 / CVE-2021-42013 (경로 조작으로 파일 노출·원격 실행)",
     "fix": "Apache 를 2.4.51 이상으로 바로 업데이트하세요."},
    {"id": "nginx_resolver", "name": "nginx", "cmd": [["nginx", "-v"]], "rx": r"nginx/([\d.]+)",
     "ranges": [("0.6.18", "1.20.1")], "severity": 3, "cve": "CVE-2021-23017 (resolver 사용 시 메모리 손상)",
     "fix": "nginx 를 1.20.1 이상으로 업데이트하세요 (설정에 resolver 를 쓰는 경우 특히 위험)."},
    {"id": "php_cgi_windows", "name": "PHP", "cmd": [["php", "-v"]], "rx": r"PHP ([\d.]+)", "windows_only": True,
     "ranges": [("0", "8.1.29"), ("8.2.0", "8.2.20"), ("8.3.0", "8.3.8")], "severity": 4,
     "cve": "CVE-2024-4577 (Windows PHP-CGI 원격 실행, 한국어 Windows 에서 특히 위험)",
     "fix": "PHP 를 8.1.29 / 8.2.20 / 8.3.8 이상으로 업데이트하고, PHP-CGI 모드 대신 PHP-FPM 이나 mod_php 를 쓰세요."},
    {"id": "php_eol", "name": "PHP", "cmd": [["php", "-v"]], "rx": r"PHP ([\d.]+)", "eol": "8.1.0", "severity": 3,
     "cve": "지원 종료 버전 (보안 패치 없음)", "fix": "PHP 8.2 이상으로 올리세요."},
    {"id": "openssl_heartbleed", "name": "OpenSSL", "cmd": [["openssl", "version"]], "rx": r"OpenSSL ([\d.]+[a-z]?)",
     "ranges": [("1.0.1", "1.0.1g")], "severity": 4, "cve": "CVE-2014-0160 (Heartbleed, 메모리 유출)",
     "fix": "OpenSSL 을 지원되는 버전(3.5 LTS 등)으로 업데이트하세요."},
    {"id": "openssl_eol", "name": "OpenSSL", "cmd": [["openssl", "version"]], "rx": r"OpenSSL ([\d.]+[a-z]?)",
     "eol": "3.5.0", "severity": 2, "cve": "지원 종료 계열 (1.x, 3.0~3.4 는 2026-12 기준 공식 지원 종료)",
     "fix": "배포판 보안 업데이트가 계속 나오는지 확인하고, 아니면 OpenSSL 3.5 LTS 이상으로 올리세요."},
    {"id": "mysql_eol", "name": "MySQL", "cmd": [["mysqld", "--version"], ["mysql", "--version"]],
     "rx": r"Ver ([\d.]+)(?!.*MariaDB)", "eol": "8.1.0", "severity": 3,
     "cve": "지원 종료 (MySQL 5.7: 2023-10, 8.0: 2026-04)", "fix": "MySQL 8.4 LTS 이상으로 올리세요."},
    {"id": "exim_wizard", "name": "Exim", "cmd": [["exim", "-bV"], ["exim4", "-bV"]], "rx": r"Exim version ([\d.]+)",
     "ranges": [("4.87", "4.92")], "severity": 4, "cve": "CVE-2019-10149 (원격 명령 실행)",
     "fix": "Exim 을 최신 버전으로 업데이트하세요."},
    {"id": "exim_2023", "name": "Exim", "cmd": [["exim", "-bV"], ["exim4", "-bV"]], "rx": r"Exim version ([\d.]+)",
     "ranges": [("4.92", "4.96.1")], "severity": 3, "cve": "CVE-2023-42115 (인증 처리 원격 실행)",
     "fix": "Exim 을 4.96.1 이상으로 업데이트하세요."},
    {"id": "samba_fruit", "name": "Samba", "cmd": [["smbd", "-V"]], "rx": r"Version ([\d.]+)",
     "ranges": [("0", "4.13.17"), ("4.14.0", "4.14.12"), ("4.15.0", "4.15.5")], "severity": 3,
     "cve": "CVE-2021-44142 (vfs_fruit 사용 시 원격 root 실행)", "fix": "Samba 를 4.15.5 이상으로 업데이트하세요."},
]
DISTRO_HINT = re.compile(r"ubuntu|debian|deb\d|\+deb|\.el\d|el\d_|fc\d\d|amzn|red hat|centos|rocky|alma|suse", re.I)
LOG4J_RX = re.compile(r"log4j-core-(\d+\.\d+(?:\.\d+)?)(?:-[\w.]+)?\.jar$", re.I)
LOG4J_RX1 = re.compile(r"log4j-(1\.\d+(?:\.\d+)?)\.jar$", re.I)
LOG4J_DIRS_LINUX = ["/opt", "/srv", "/usr/share", "/usr/local", "/var/lib", "/home"]
LOG4J_DIRS_WINDOWS = [r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData", r"C:\apps", r"C:\tomcat"]


def vtuple(v: str) -> tuple:
    """'8.9p1' -> (8,9,0,1), '1.0.1g' -> (1,0,1,7), '2.4.49' -> (2,4,49,0). 비교용."""
    v = v.strip()
    m = re.match(r"^(\d+(?:\.\d+)*)(?:p(\d+)|([a-z]))?", v, re.I)
    if not m:
        return (0,)
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 3:
        nums.append(0)
    extra = int(m.group(2)) if m.group(2) else (ord(m.group(3).lower()) - 96 if m.group(3) else 0)
    return tuple(nums[:3]) + (extra,)


class Ctx:
    """명령 실행·파일 접근 (시험에서 바꿔 끼움)."""

    def __init__(self, runner=None, reader=None, exists=None, walker=None, system=None, today=None):
        self.runner = runner or self._run
        self.reader = reader or self._read
        self.exists = exists or os.path.exists
        self.walker = walker or os.walk
        self.system = (system or platform.system()).lower()
        self.today = today or date.today()

    @staticmethod
    def _run(argv, timeout):
        try:
            p = subprocess.run(argv, capture_output=True, timeout=timeout, shell=False,
                               stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return None, ""
        out = (p.stdout or b"") + b"\n" + (p.stderr or b"")
        for enc in ("utf-8", "cp949"):
            try:
                return p.returncode, out.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, out.decode("utf-8", "replace")

    @staticmethod
    def _read(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def run(self, argv, timeout=60):
        return self.runner(argv, timeout)

    def ps(self, script, timeout=120):
        return self.runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout)


def F(fid, title, status, severity, evidence, fix="", cve="", category="패치"):
    return {"id": fid, "title": title, "status": status, "severity": severity, "evidence": evidence,
            "remediation": fix, "cve": cve, "category": category}


# ====================================================================== Windows
def windows_checks(ctx: Ctx) -> list[dict]:
    out = []
    rc, txt = ctx.ps("Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | "
                     "Select-Object ProductName,CurrentBuild,UBR,DisplayVersion,EditionID,InstallationType | "
                     "ConvertTo-Json -Compress", 60)
    info = {}
    try:
        info = json.loads(txt.strip().splitlines()[0]) if txt.strip() else {}
    except (ValueError, IndexError):
        info = {}
    out.append(win_eos(info, ctx.today))

    # 마지막 업데이트 날짜
    rc, txt = ctx.ps("$s=New-Object -ComObject Microsoft.Update.Session;$h=$s.CreateUpdateSearcher();"
                     "$n=$h.GetTotalHistoryCount();if($n -gt 0){$h.QueryHistory(0,[Math]::Min($n,100))|"
                     "Where-Object {$_.ResultCode -eq 2}|Sort-Object Date -Descending|Select-Object -First 1 "
                     "@{n='d';e={$_.Date.ToString('yyyy-MM-dd')}},Title|ConvertTo-Json -Compress}", 120)
    last = None
    m = re.search(r'"d"\s*:\s*"(\d{4}-\d{2}-\d{2})"', txt or "")
    if not m:
        rc, txt = ctx.ps("Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | "
                         "Select-Object -First 1 @{n='d';e={$_.InstalledOn.ToString('yyyy-MM-dd')}} | ConvertTo-Json -Compress", 120)
        m = re.search(r'"d"\s*:\s*"(\d{4}-\d{2}-\d{2})"', txt or "")
    if m:
        last = datetime.strptime(m.group(1), "%Y-%m-%d").date()
    out.append(age_finding(last, ctx.today))

    # 설치 안 된 업데이트 (Windows Update 검색 - 몇 분 걸릴 수 있음)
    rc, txt = ctx.ps("$s=New-Object -ComObject Microsoft.Update.Session;$r=$s.CreateUpdateSearcher()."
                     "Search(\"IsInstalled=0 and Type='Software' and IsHidden=0\");$u=@($r.Updates|ForEach-Object{"
                     "@{t=$_.Title;s=[string]$_.MsrcSeverity;c=(@($_.Categories|ForEach-Object{$_.Name})-join ',')}});"
                     "@{n=$u.Count;u=$u}|ConvertTo-Json -Compress -Depth 4", 600)
    out.append(win_pending(txt))
    return out


def win_eos(info: dict, today: date) -> dict:
    try:
        build = int(str(info.get("CurrentBuild") or "0"))
    except ValueError:
        build = 0
    if not build:
        return F("os_eos", "운영체제 지원 기간", "na", 3, "Windows 버전을 읽지 못했습니다")
    product = str(info.get("ProductName") or "")
    server = "server" in product.lower() or str(info.get("InstallationType") or "").lower() == "server"
    ltsc = "ltsc" in product.lower() or "ltsb" in product.lower() or "ltsc" in str(info.get("EditionID") or "").lower()
    if server:
        name, end = next((n, e) for b, n, e in WIN_SERVER_BUILDS if build >= b)
    elif ltsc and build in WIN_LTSC:
        name, end = WIN_LTSC[build]
    else:
        name, end = next((n, e) for b, n, e in WIN_CLIENT_BUILDS if build >= b)
    ev = f"{name} (빌드 {build}.{info.get('UBR', '')}, {product}) · 지원 종료일 {end}"
    if end < today:
        note = " ESU(확장 보안 업데이트)에 가입했다면 예외입니다." if "Windows 10 22H2" in name else ""
        return F("os_eos", "운영체제 지원 기간", "fail", 4, ev + " → 이미 지원이 끝나 보안 패치가 나오지 않습니다",
                 "지원되는 Windows 로 올리세요 (Windows 11 최신 버전 / Windows Server 2022 이상)." + note, category="운영체제")
    if (end - today).days < 180:
        return F("os_eos", "운영체제 지원 기간", "fail", 2, ev + f" → {(end - today).days}일 뒤 지원 종료",
                 "지원 종료 전에 업그레이드 계획을 세우세요.", category="운영체제")
    return F("os_eos", "운영체제 지원 기간", "pass", 3, ev, category="운영체제")


def age_finding(last: date | None, today: date) -> dict:
    if last is None:
        return F("update_age", "마지막 보안 업데이트", "na", 3, "업데이트 기록을 읽지 못했습니다 (관리자 권한 필요)")
    days = (today - last).days
    if days > 60:
        return F("update_age", "마지막 보안 업데이트", "fail", 3, f"마지막 업데이트 설치 {last} ({days}일 전)",
                 "Windows Update 를 실행해 밀린 보안 업데이트를 설치하세요. 자동 업데이트가 꺼져 있지 않은지도 확인하세요.")
    return F("update_age", "마지막 보안 업데이트", "pass", 3, f"마지막 업데이트 설치 {last} ({days}일 전)")


def win_pending(txt: str) -> dict:
    try:
        d = json.loads((txt or "").strip().splitlines()[0])
    except (ValueError, IndexError):
        return F("pending_updates", "설치 안 된 업데이트", "na", 3,
                 "Windows Update 검색 실패 (인터넷·WSUS 연결 또는 관리자 권한 확인)")
    ups = d.get("u") or []
    if isinstance(ups, dict):
        ups = [ups]
    sec = [u for u in ups if "security" in str(u.get("c", "")).lower() or "보안" in str(u.get("c", ""))
           or str(u.get("s", "")).lower() in ("critical", "important")]
    crit = [u for u in ups if str(u.get("s", "")).lower() == "critical"]
    if not ups:
        return F("pending_updates", "설치 안 된 업데이트", "pass", 3, "설치할 업데이트 없음")
    sev = 4 if crit else 3 if sec else 2
    names = ", ".join(str(u.get("t", ""))[:60] for u in (crit or sec or ups)[:3])
    return F("pending_updates", "설치 안 된 업데이트", "fail", sev,
             f"설치 안 된 업데이트 {len(ups)}개 (보안 {len(sec)}, 긴급 {len(crit)}): {names}",
             "Windows Update 에서 업데이트를 설치하고 재부팅하세요.")


# ====================================================================== Linux
def parse_os_release(text: str) -> dict:
    d = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip().strip('"')
    return d


def linux_eos(osr: dict, today: date) -> dict:
    oid, ver = osr.get("ID", "").lower(), osr.get("VERSION_ID", "")
    name = osr.get("PRETTY_NAME") or f"{oid} {ver}"
    if not oid:
        return F("os_eos", "운영체제 지원 기간", "na", 3, "/etc/os-release 를 읽지 못했습니다", category="운영체제")
    if oid == "centos" and "stream" in name.lower():
        end = {"8": date(2024, 5, 31), "9": date(2027, 5, 31)}.get(ver.split(".")[0])
    elif oid == "ubuntu" and ver and ver not in ("14.04", "16.04", "18.04", "20.04", "22.04", "24.04", "26.04"):
        # 일반(비 LTS) 버전: 출시 후 9개월
        try:
            y, m = (int(x) for x in ver.split(".")[:2])
            mm = m + 9
            end = date(2000 + y + (mm - 1) // 12, (mm - 1) % 12 + 1, 28)
        except ValueError:
            end = None
    else:
        end = LINUX_EOL.get((oid, ver)) or LINUX_EOL.get((oid, ver.split(".")[0]))
    if end is None:
        return F("os_eos", "운영체제 지원 기간", "na", 2, f"{name}: 지원 종료표에 없는 배포판입니다", category="운영체제")
    ev = f"{name} · 무상 보안 지원 종료일 {end}"
    if end < today:
        return F("os_eos", "운영체제 지원 기간", "fail", 4, ev + " → 지원이 끝나 보안 패치가 나오지 않습니다",
                 "지원되는 버전으로 업그레이드하세요 (Ubuntu 24.04, Debian 12/13, Rocky/Alma 9 등). 유료 연장 지원(ESM/ELS)에 가입했다면 예외입니다.",
                 category="운영체제")
    if (end - today).days < 180:
        return F("os_eos", "운영체제 지원 기간", "fail", 2, ev + f" → {(end - today).days}일 뒤 종료",
                 "업그레이드 계획을 세우세요.", category="운영체제")
    return F("os_eos", "운영체제 지원 기간", "pass", 3, ev, category="운영체제")


def linux_pending(ctx: Ctx) -> dict:
    if ctx.exists("/usr/bin/apt") or ctx.exists("/usr/bin/apt-get"):
        rc, txt = ctx.run(["apt", "list", "--upgradable"], 120)
        if rc is None:
            return F("pending_updates", "설치 안 된 업데이트", "na", 3, "apt 실행 실패")
        lines = [ln for ln in txt.splitlines() if "/" in ln and "[upgradable" in ln]
        sec = [ln for ln in lines if "-security" in ln.split()[0]]
        return _pending(len(lines), len(sec), "sudo apt update && sudo apt upgrade",
                        "(마지막 apt update 기준 - 목록이 오래됐을 수 있음)")
    for tool in ("dnf", "yum"):
        if ctx.exists(f"/usr/bin/{tool}"):
            rc, txt = ctx.run([tool, "-q", "check-update"], 300)
            if rc is None:
                return F("pending_updates", "설치 안 된 업데이트", "na", 3, f"{tool} 실행 실패")
            lines = [ln for ln in txt.splitlines() if re.match(r"^\S+\.\S+\s+\S+\s+\S+\s*$", ln)
                     and not ln.startswith(("Obsoleting", "Last metadata", "Security:"))]
            rc2, txt2 = ctx.run([tool, "-q", "updateinfo", "list", "--security"], 300)
            sec = [ln for ln in (txt2 or "").splitlines() if re.search(r"(Important|Critical|Moderate|Low)/Sec", ln)]
            return _pending(len(lines), len(sec), f"sudo {tool} upgrade --security", "")
    return F("pending_updates", "설치 안 된 업데이트", "na", 2, "지원하는 패키지 관리자(apt/dnf/yum)를 찾지 못했습니다")


def _pending(total: int, sec: int, cmd: str, note: str) -> dict:
    if total == 0:
        return F("pending_updates", "설치 안 된 업데이트", "pass", 3, "업그레이드할 패키지 없음 " + note)
    return F("pending_updates", "설치 안 된 업데이트", "fail", 3 if sec else 2,
             f"업그레이드 대기 {total}개 (보안 {sec}개) {note}", f"{cmd} 로 업데이트하세요.")


def linux_reboot(ctx: Ctx) -> dict:
    rc, running = ctx.run(["uname", "-r"], 10)
    running = (running or "").strip().splitlines()[0] if running and running.strip() else ""
    if ctx.exists("/var/run/reboot-required") or ctx.exists("/run/reboot-required"):
        return F("reboot", "재부팅 필요", "fail", 2, f"업데이트 적용에 재부팅이 필요합니다 (실행 중 커널 {running})",
                 "업무 시간 외에 재부팅하세요. 재부팅 전까지 새 커널의 보안 패치가 적용되지 않습니다.")
    if ctx.exists("/usr/bin/needs-restarting"):
        rc, _ = ctx.run(["needs-restarting", "-r"], 60)
        if rc == 1:
            return F("reboot", "재부팅 필요", "fail", 2, f"업데이트 적용에 재부팅이 필요합니다 (실행 중 커널 {running})",
                     "업무 시간 외에 재부팅하세요.")
    return F("reboot", "재부팅 필요", "pass", 2, f"재부팅 필요 없음 (실행 중 커널 {running or '-'})")


# ====================================================================== 소프트웨어 버전
def _in_ranges(v: tuple, ranges) -> bool:
    return any(vtuple(lo) <= v < vtuple(hi) for lo, hi in ranges)


def software_checks(ctx: Ctx, log4j: bool = True) -> list[dict]:
    out, cache = [], {}
    for e in VULN_TABLE:
        if e.get("windows_only") and ctx.system != "windows":
            continue
        txt = None
        for argv in e["cmd"]:
            key = tuple(argv)
            if key not in cache:
                cache[key] = ctx.run(argv, 20)
            rc, t = cache[key]
            if rc is not None and t and re.search(e["rx"], t):
                txt = t
                break
        if txt is None:
            continue  # 설치 안 됨
        m = re.search(e["rx"], txt)
        raw = m.group(1)
        v = vtuple(raw)
        line = txt.strip().splitlines()[0][:120] if txt.strip() else raw
        title = f"{e['name']} 취약 버전" if "ranges" in e else f"{e['name']} 지원 종료"
        bad = _in_ranges(v, e["ranges"]) if "ranges" in e else v < vtuple(e["eol"])
        if not bad:
            out.append(F(e["id"], title, "pass", e["severity"], f"{e['name']} {raw}", cve=e["cve"], category="소프트웨어"))
            continue
        distro = bool(DISTRO_HINT.search(txt))
        if distro:
            out.append(F(e["id"], title, "review", e["severity"],
                         f"{line} → 원래 버전 번호로는 {e['cve']} 대상이지만, 배포판 패키지는 보안 패치를 덧붙이므로 "
                         "'설치 안 된 업데이트'가 없으면 대부분 안전합니다", e["fix"], e["cve"], "소프트웨어"))
        else:
            out.append(F(e["id"], title, "fail", e["severity"], f"{line} → {e['cve']}", e["fix"], e["cve"], "소프트웨어"))
    if log4j:
        out += log4j_checks(ctx)
    return out


def log4j_checks(ctx: Ctx, max_entries: int = 200000, max_depth: int = 7, budget: float = 60.0) -> list[dict]:
    roots = LOG4J_DIRS_WINDOWS if ctx.system == "windows" else LOG4J_DIRS_LINUX
    found, seen, start = [], 0, time.monotonic()
    for root in roots:
        if not ctx.exists(root):
            continue
        base_depth = root.rstrip("\\/").count(os.sep)
        for dirpath, dirnames, filenames in ctx.walker(root):
            seen += len(filenames) + len(dirnames)
            if seen > max_entries or time.monotonic() - start > budget:
                dirnames[:] = []
                break
            if dirpath.count(os.sep) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if not fnmatch.fnmatch(d.lower(), ".*") and d.lower() not in
                           ("proc", "sys", "node_modules", "windows", "$recycle.bin")]
            for f in filenames:
                m = LOG4J_RX.search(f)
                if m:
                    found.append((os.path.join(dirpath, f), m.group(1), 2))
                m1 = LOG4J_RX1.search(f)
                if m1:
                    found.append((os.path.join(dirpath, f), m1.group(1), 1))
    out = []
    for path, ver, major in found[:50]:
        v = vtuple(ver)
        if major == 1:
            out.append(F("log4j1", "Log4j 1.x (지원 종료)", "fail", 3, f"{path} ({ver})",
                         "Log4j 1.x 는 2015년 지원 종료되었고 CVE-2019-17571 등이 고쳐지지 않습니다. 해당 프로그램을 업데이트하세요.",
                         "CVE-2019-17571", "소프트웨어"))
        elif v < vtuple("2.15.0") and v >= vtuple("2.0"):
            if v in (vtuple("2.12.2"), vtuple("2.12.3"), vtuple("2.12.4"), vtuple("2.3.1"), vtuple("2.3.2")):
                continue  # Java 7/6 용 수정판
            out.append(F("log4shell", "Log4Shell 취약 Log4j", "fail", 4, f"{path} ({ver})",
                         "이 jar 를 쓰는 프로그램을 즉시 업데이트하세요 (Log4j 2.17.1 이상). 당장 어려우면 외부 접속을 막으세요.",
                         "CVE-2021-44228 (Log4Shell, 원격 코드 실행)", "소프트웨어"))
        elif v < vtuple("2.17.1"):
            out.append(F("log4j_old", "Log4j 2.17.1 미만", "fail", 3, f"{path} ({ver})",
                         "Log4j 2.17.1 이상을 쓰는 버전으로 프로그램을 업데이트하세요.",
                         "CVE-2021-45046 / CVE-2021-45105 / CVE-2021-44832", "소프트웨어"))
    return out


# ====================================================================== 실행기
class PatchChecker:
    def __init__(self, cfg: dict, db, lock, engine=None, ctx: Ctx | None = None, clock=time.time):
        c = cfg.get("patches") or {}
        self.enabled = bool(c.get("enabled", True))
        self.interval_hours = float(c.get("interval_hours", 24))
        self.scan_log4j = bool(c.get("scan_log4j", True))
        self.db, self.lock, self.engine = db, lock, engine
        self.ctx = ctx or Ctx()
        self.clock = clock
        self.running = False
        with self.lock:
            self.db.executescript("""
CREATE TABLE IF NOT EXISTS patch_runs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, platform TEXT, results TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS patch_alerted(fid TEXT, day TEXT, PRIMARY KEY(fid, day));
""")
            self.db.commit()

    def collect(self) -> list[dict]:
        ctx = self.ctx
        if ctx.system == "windows":
            res = windows_checks(ctx)
        else:
            res = [linux_eos(parse_os_release(ctx.reader("/etc/os-release") or ""), ctx.today),
                   linux_pending(ctx), linux_reboot(ctx)]
        res += software_checks(ctx, self.scan_log4j)
        return res

    def run(self) -> dict:
        if self.running:
            return {"ok": False, "message": "이미 점검 중입니다"}
        self.running = True
        try:
            res = self.collect()
        finally:
            self.running = False
        counts = {k: sum(1 for r in res if r["status"] == k) for k in ("pass", "fail", "review", "na")}
        summary = {"counts": counts, "critical": sum(1 for r in res if r["status"] == "fail" and r["severity"] >= 4),
                   "host": socket.gethostname(), "basis": TODAY_NOTE}
        now = self.clock()
        with self.lock:
            self.db.execute("INSERT INTO patch_runs(ts,platform,results,summary) VALUES(?,?,?,?)",
                            (now, self.ctx.system, json.dumps(res, ensure_ascii=False),
                             json.dumps(summary, ensure_ascii=False)))
            self.db.execute("DELETE FROM patch_runs WHERE id NOT IN (SELECT id FROM patch_runs ORDER BY id DESC LIMIT 30)")
            self.db.commit()
        self._alerts(res, now)
        return {"ok": True, "summary": summary}

    def _alerts(self, res: list[dict], now: float):
        if self.engine is None:
            return
        day = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        for r in res:
            if r["status"] != "fail" or r["severity"] < 4:
                continue
            with self.lock:
                if self.db.execute("SELECT 1 FROM patch_alerted WHERE fid=? AND day=?", (r["id"], day)).fetchone():
                    continue
                self.db.execute("INSERT INTO patch_alerted(fid,day) VALUES(?,?)", (r["id"], day))
                self.db.commit()
            self.engine.raise_alert(Alert(
                rule_id="patch." + r["id"], title=f"패치 필요: {r['title']}", severity=4, category="misconfiguration",
                mitre="T1190", src_ip=None, user=None, host=socket.gethostname(), source="patch",
                description=f"{r['evidence']} / 조치: {r['remediation']}"))

    def latest(self) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT ts, platform, results, summary FROM patch_runs ORDER BY id DESC LIMIT 1").fetchone()
        if not r:
            return {"running": self.running} if self.running else None
        return {"ts": r[0], "platform": r[1], "results": json.loads(r[2]), **json.loads(r[3]), "running": self.running}

    def start(self):
        if self.enabled:
            threading.Thread(target=self._loop, name="patches", daemon=True).start()

    def _loop(self):
        time.sleep(120)  # 시작 직후 부하를 피해 2분 뒤 첫 점검
        while True:
            try:
                last = self.latest()
                if not last or not last.get("ts") or self.clock() - last["ts"] > self.interval_hours * 3600:
                    self.run()
            except Exception as e:  # noqa: BLE001
                log.exception("패치 점검 오류: %s", e)
            time.sleep(600)


def register(app, checker: PatchChecker, deps: dict):
    V, AN, audit = deps["V"], deps["AN"], deps["audit"]

    @app.get("/api/patches/latest", dependencies=V)
    def patches_latest():
        return checker.latest() or {}

    @app.post("/api/patches/run", dependencies=AN)
    def patches_run(request: Request):
        if checker.running:
            return {"ok": False, "message": "이미 점검 중입니다"}
        threading.Thread(target=checker.run, daemon=True).start()
        audit(request, "patches.run")
        return {"ok": True, "message": "패치 점검을 시작했습니다 (Windows Update 검색은 몇 분 걸릴 수 있습니다)"}

