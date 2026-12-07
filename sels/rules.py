"""탐지 엔진 (호스트/로그 기반 IDS).

단일 이벤트 시그니처 + 시간 창(sliding window) 기반 임계치 + 상관 분석을 수행한다.
LLM 없이도 동작하며, 차단(IPS) 여부는 오직 여기서 정한 규칙으로만 결정한다.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque

from .models import Alert, Event

# (rule_id, 제목, 심각도, MITRE ATT&CK, 정규식)
WEB_PATTERNS = [
    ("web.log4shell", "Log4Shell(JNDI) 공격 시도", 4, "T1190", re.compile(r"\$\{\s*(jndi|\$\{lower:j\})", re.I)),
    ("web.cmdi", "OS 명령어 삽입 시도", 4, "T1059",
     # 명령 뒤에 '=' 가 오면 제외한다 ('a=1;id=5' 처럼 세미콜론으로 구분한 정상 파라미터)
     re.compile(r"(;|\||`|\$\(|&&)\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|cmd(\.exe)?|ping)(?![\w=])", re.I)),
    ("web.webshell", "웹셸 접근/실행 의심", 4, "T1505.003",
     # 이 규칙은 '심각' 등급이라 자동 차단까지 이어진다. 'cmd=list' 같은 정상 파라미터나 'cmdline.php' 같은
     # 정상 파일로 이용자를 차단하지 않도록, 알려진 웹셸 이름(정확히)과 '값이 운영체제 명령인 파라미터'만 본다.
     re.compile(r"/(c99|r57|wso|b374k|alfa|shell|cmd|webshell)(shell)?[\d_-]{0,8}\.(php\d?|phtml|jspx?|aspx?|ashx)\b"
                r"|[?&](cmd|exec|command|execute)=(/(usr/)?s?bin/)?(whoami|id|ls|dir|cat|uname|pwd|ipconfig|ifconfig|"
                r"netstat|net|ping|wget|curl|powershell|cmd|bash|sh|nc|echo)(?![\w.=-])", re.I)),
    ("web.sqli", "SQL 인젝션 시도", 3, "T1190",
     re.compile(r"(\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|"
                r"\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema|xp_cmdshell|;\s*drop\s+table|"
                r"\bwaitfor\s+delay\b|extractvalue\s*\(|updatexml\s*\()", re.I)),
    ("web.traversal", "경로 조작(디렉터리 트래버설)", 3, "T1083",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|c:\\windows\\|/proc/self/)", re.I)),
    ("web.xss", "XSS(스크립트 삽입) 시도", 2, "T1189",
     re.compile(r"(<\s*script|javascript:|\bon(error|load|mouseover|focus)\s*=|<\s*svg[^>]*\bon\w+=|document\.cookie|<\s*iframe)", re.I)),
    ("web.sensitive", "민감 파일 탐색", 2, "T1595.003",
     re.compile(r"/(\.env\b|\.git/|\.svn/|\.htpasswd|wp-config\.php|phpinfo\.php|\.aws/|id_rsa|"
                r"web\.config|[\w-]*backup[\w-]*\.(zip|sql|tar\.gz|bak)|\w+\.sql\b|server-status)", re.I)),
]
SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|\bdirb\b|wpscan|nuclei|acunetix|nessus|openvas|"
    r"hydra|feroxbuster|\bffuf\b|whatweb|arachni|w3af|netsparker|appscan|jndi)", re.I)

# Windows / Linux 명령줄 악성 행위 패턴
WIN_CMD_PATTERNS = [
    ("win.ransomware_prep", "랜섬웨어 행위(섀도 복사본/복구 삭제)", 4, "T1490",
     re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|"
                r"bcdedit.*recoveryenabled\s+no|wbadmin(\.exe)?\s+delete", re.I)),
    ("win.cred_dump", "자격증명 탈취 도구 실행", 4, "T1003",
     re.compile(r"mimikatz|sekurlsa::|lsadump::|procdump.*lsass|comsvcs\.dll.*minidump|ntdsutil.*ifm", re.I)),
    ("win.ps_download", "PowerShell 원격 스크립트 다운로드 실행", 4, "T1059.001",
     re.compile(r"(iex|invoke-expression)[\s\S]*(downloadstring|net\.webclient|invoke-webrequest|iwr\s)|downloadstring\s*\(", re.I)),
    ("win.ps_encoded", "인코딩된 PowerShell 명령 실행", 3, "T1059.001",
     # powershell / pwsh, '-' 또는 '/' 로 시작하는 옵션, EncodedCommand 의 모든 줄임꼴(-e, -ec, -enc …),
     # 값은 공백이나 ':' 뒤에 오고 따옴표로 싸여 있을 수 있다 (-enc "SQB…", -EncodedCommand:SQB…).
     re.compile(r"(powershell|pwsh)(\.exe)?[\s\S]*\s[-/\u2013\u2014\u2015]"
                r"(ec|e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?)"
                r"(\s+|\s*:\s*)[\"']?[A-Za-z0-9+/=]{20,}", re.I)),
    ("win.lolbin_download", "LOLBin 이용 파일 다운로드", 3, "T1105",
     re.compile(r"certutil(\.exe)?.*-urlcache|bitsadmin(\.exe)?.*/transfer|mshta(\.exe)?\s+https?:|regsvr32.*/i:https?:", re.I)),
    ("win.cmd_user_add", "명령줄로 계정/관리자 추가", 3, "T1136.001",
     re.compile(r"net1?\s+user\s+\S+\s+\S+\s+/add|net1?\s+localgroup\s+(administrators|\"?administrators\"?)\s+\S+\s+/add", re.I)),
    ("win.run_key", "레지스트리 자동 실행 등록", 3, "T1547.001",
     re.compile(r"reg(\.exe)?\s+add\s+.*\\currentversion\\run", re.I)),
    ("win.defender_off", "백신(Defender) 무력화 시도", 4, "T1562.001",
     re.compile(r"set-mppreference.*-disable(realtimemonitoring|ioavprotection|behaviormonitoring)\s+\$?true|"
                r"add-mppreference.*-exclusionpath", re.I)),
]
LINUX_PATTERNS = [
    ("linux.curl_pipe_sh", "원격 스크립트 다운로드 후 즉시 실행", 4, "T1059.004",
     re.compile(r"(curl|wget)\s+[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I)),
    ("linux.reverse_shell", "리버스 셸 의심", 4, "T1059",
     re.compile(r"/dev/tcp/\d|\bnc(at)?\s+(-\w+\s+)*-[a-z]*e\s|bash\s+-i\s+>&|python[23]?\s+-c\s+.*socket", re.I)),
    ("linux.miner", "암호화폐 채굴기 의심", 4, "T1496", re.compile(r"xmrig|minerd|stratum\+tcp|cryptonight", re.I)),
    ("linux.suid", "SUID 권한 설정", 3, "T1548.001",
     re.compile(r"chmod\s+(-\w+\s+)*([ugoa]*\+s\b|[4-7][0-7]{3}\b)")),
    ("linux.clear_logs", "로그/흔적 삭제 시도", 3, "T1070",
     re.compile(r"history\s+-c|rm\s+(-\w+\s+)*\S*(/var/log|\.bash_history)|shred\s+.*log|>\s*/var/log/\S+", re.I)),
]
# Referer 헤더에도 적용하는 웹 룰 (정상 주소에는 나오지 않는 패턴만)
REFERER_RULES = frozenset({"web.log4shell", "web.cmdi"})
# 로그인·인증을 처리하는 프로그램. 이들의 로그 본문에는 접속을 시도한 쪽이 보낸 이름이 그대로 들어가므로
# 명령줄 패턴을 맞추지 않는다 (이름을 'xmrig' 로 접속해 보는 것만으로 '채굴기 실행' 경보가 뜨지 않게).
LOGIN_PROGS = frozenset({"sshd", "sshd-session", "sshd-auth", "login", "su", "passwd", "vsftpd", "proftpd",
                         "pure-ftpd", "dovecot", "saslauthd", "postfix/smtpd", "systemd-logind", "gdm-password",
                         "xrdp-sesman", "telnetd", "in.telnetd", "dropbear"})
# 포트 스캔 집계에서 빼는 방화벽 처리 결과 (통과시킨 것, UFW 감사 기록, Windows 방화벽의 유실 알림)
FW_NOT_BLOCKED = frozenset({"ALLOW", "AUDIT", "INFO-EVENTS-LOST"})
ADMIN_GROUP = re.compile(r"admin|administrators|관리자|domain admins|enterprise admins|sudo|wheel|root", re.I)

WIN_SINGLE = {
    1102: ("win.log_cleared", "Windows 보안 로그 삭제", 4, "T1070.001", "defense-evasion"),
    4720: ("win.user_created", "새 사용자 계정 생성", 2, "T1136.001", "persistence"),
    4732: ("win.group_add", "로컬 그룹에 구성원 추가", 2, "T1098", "privilege-escalation"),
    4728: ("win.group_add", "글로벌 그룹에 구성원 추가", 2, "T1098", "privilege-escalation"),
    4756: ("win.group_add", "유니버설 그룹에 구성원 추가", 2, "T1098", "privilege-escalation"),
    7045: ("win.service_installed", "새 서비스 설치", 3, "T1543.003", "persistence"),
    4697: ("win.service_installed", "새 서비스 설치", 3, "T1543.003", "persistence"),
    4698: ("win.task_created", "예약 작업 생성", 2, "T1053.005", "persistence"),
    4740: ("win.lockout", "계정 잠김", 2, "T1110", "credential-access"),
}


class Window:
    """키별 시간 창 카운터.

    시각은 이벤트 시각(로그에 적힌 시각)이라 순서가 뒤바뀌어 들어올 수 있다 (여러 파일·여러 에이전트,
    밀린 로그). 그래서 키마다 기록을 시각 순으로 두고, 돌려주는 것은 '지금 이벤트가 든 시간 창 안의 기록'뿐이다.
    예전에는 맨 앞만 잘라 내서, 늦게 도착한 옛 기록이 뒤에 남아 계속 세어졌다.
    순서대로 들어올 때의 결과는 예전과 같다. 키마다 maxlen 개, 오래 조용한 키는 gc 가 지운다.
    """

    def __init__(self, maxlen: int = 2000):
        self.maxlen = max(1, int(maxlen))
        self.d: dict = defaultdict(lambda: deque(maxlen=self.maxlen))
        self._ops = 0

    def add(self, key, now: float, window: float, value=None) -> deque:
        """기록을 하나 넣고, 이 이벤트가 든 시간 창(길이 window)의 기록들을 돌려준다.

        순서대로 들어오면 [now - window, now]. 늦게 도착한 이벤트(now 가 가장 늦은 기록보다 이름)면
        이 이벤트를 포함하는 길이 window 의 창들 가운데 기록이 가장 많은 창이다 (이 이벤트 뒤의 기록도 같은
        창에 들면 함께 센다. 거꾸로 도착한 5번의 실패도 5번으로 세어야 한다).
        """
        q = self.d[key]
        if not q or now >= q[-1][0]:
            q.append((now, value))
            self._trim(q, now, window)
            out = q
        else:
            i = len(q)
            while i > 0 and q[i - 1][0] > now:   # 뒤에서부터 자리를 찾는다 (대개 몇 칸 안 간다)
                i -= 1
            if len(q) >= self.maxlen:
                if i == 0:        # 가득 찼고 가장 오래된 것보다도 이르다: 넣을 자리가 없다
                    return self._span(q, now, window, extra=(now, value))
                q.popleft()
                i -= 1
            q.insert(i, (now, value))
            out = self._span(q, now, window)
        self._ops += 1
        if self._ops % 5000 == 0:
            self.gc(now)
        return out

    def get(self, key, now: float, window: float) -> deque:
        """[now - window, now] 안의 기록 (now 뒤의 기록은 세지 않는다)."""
        q = self.d.get(key)
        if q is None:
            return deque()
        if not q or now >= q[-1][0]:
            self._trim(q, now, window)
            return q
        return deque(e for e in q if now - window <= e[0] <= now)

    @staticmethod
    def _span(q, now, window, extra=None) -> deque:
        """now 를 포함하는 길이 window 의 창 가운데 기록이 가장 많은 창의 기록들.

        예전에는 [now - window, now] 안의 가장 이른 기록에서 창을 시작했다. 그러면 한참 전의 기록 하나가
        그 구간에 걸려 있을 때 창이 그 기록에 묶여, 바로 뒤 5초 안에 몰린 실패 5번을 2번으로 세었다.
        창의 시작을 now 이전의 기록마다 놓아 보고 가장 많이 드는 창을 고른다 (같으면 가장 이른 창).
        살피는 기록은 [now - window, now + window] 안의 것뿐이고, 키마다 maxlen 개를 넘지 않는다.
        """
        lo, hi = now - window, now + window
        cand = [e for e in q if lo <= e[0] <= hi]
        if extra is not None:
            cand.insert(0, extra)      # extra 는 q 의 어느 기록보다도 이르다
        bi = bj = j = 0
        n = len(cand)
        for i in range(n):
            t = cand[i][0]
            if t > now:
                break                  # 창은 now 를 포함해야 한다: 시작이 now 보다 늦을 수 없다
            end = t + window
            while j < n and cand[j][0] <= end:
                j += 1
            if j - i > bj - bi:
                bi, bj = i, j
            if j >= n:
                break                  # 끝까지 닿았다: 더 늦게 시작하는 창은 이보다 많을 수 없다
        return deque(cand[bi:bj])

    @staticmethod
    def _trim(q, now, window):
        while q and q[0][0] < now - window:
            q.popleft()

    def gc(self, now: float, max_age: float = 3600):
        for k in [k for k, q in self.d.items() if not q or q[-1][0] < now - max_age]:
            del self.d[k]


def _samples(q, n: int = 10) -> list:
    return [v[1] if isinstance(v, tuple) else v for _, v in list(q)[-n:] if v is not None]


class Detector:
    def __init__(self, cfg: dict):
        d = cfg.get("detection") or {}

        def th(name, t, w):
            x = d.get(name) or {}
            return int(x.get("threshold", t)), float(x.get("window", w))

        self.ssh = th("ssh_bruteforce", 5, 60)
        self.winbf = th("win_bruteforce", 5, 60)
        self.webscan = th("web_scan", 30, 60)
        self.portscan = th("port_scan", 15, 60)
        self.success_window = float(d.get("success_after_fail_window", 600))
        self.w = Window()

    def process(self, ev: Event, now: float | None = None) -> list[Alert]:
        # 시간 창은 '받은 시각'이 아니라 이벤트 시각(로그에 적힌 시각)으로 센다. 밀린 로그를 한꺼번에
        # 읽을 때 며칠 치 실패가 몇 초 안에 들어와도 '60초에 5회' 같은 임계치가 잘못 걸리지 않는다.
        # (파서가 믿기 어려운 시각은 버리고 받은 시각을 넣어 주므로 ev.ts 는 항상 쓸 수 있는 값이다.)
        if now is None:
            now = ev.ts if isinstance(ev.ts, (int, float)) and ev.ts > 0 else time.time()
        fn = getattr(self, "_" + ev.source, None)
        return fn(ev, now) if fn else []

    @staticmethod
    def mk(rule_id, title, sev, category, mitre, ev: Event, desc="", block=False, count=1, samples=None) -> Alert:
        return Alert(rule_id=rule_id, title=title, severity=sev, category=category, mitre=mitre,
                     src_ip=ev.src_ip, user=ev.user, host=ev.host, source=ev.source,
                     description=desc, samples=samples or [ev.raw], block=block, count=count)

    # ------------------------------------------------------------ 웹
    def _web(self, ev: Event, now: float) -> list[Alert]:
        out = []
        f = ev.fields
        target, ua = f.get("decoded", ""), f.get("ua", "")
        ref = f.get("referer_decoded") or ""
        for rid, title, sev, mitre, rx in WEB_PATTERNS:  # 심각도 높은 순, 첫 매칭만
            m = rx.search(target) or (rx.search(ua) if rid in ("web.log4shell", "web.cmdi", "web.sqli") else None)
            where = ""
            if not m and ref and rid in REFERER_RULES:
                # Referer 헤더에 실린 공격 문자열. 평범한 Referer(검색 사이트 주소, 직전 페이지 주소)에는
                # 'union select' 같은 말이 흔히 들어 있어, 정상 주소에 나올 수 없는 패턴만 본다.
                m = rx.search(ref)
                where = "Referer 헤더"
            if m:
                status = f.get("status", 0)
                block = sev >= 3
                if where and rid != "web.log4shell":
                    # 헤더의 명령어 삽입 모양은 확신이 덜하다: 한 단계 낮추고 자동 차단하지 않는다
                    sev, block = max(1, sev - 1), False
                desc = f"매칭 패턴: {m.group(0)[:120]!r} / 응답코드 {status}"
                if where:
                    desc += f" / 위치: {where}"
                if 200 <= status < 300 and sev >= 3:
                    desc += " (응답 200: 공격이 성공했을 가능성 확인 필요)"
                out.append(self.mk(rid, title, sev, "web-attack", mitre, ev, desc, block=block))
                break
        if SCANNER_UA.search(ua):
            out.append(self.mk("web.scanner", "자동화 취약점 스캐너 탐지", 2, "recon", "T1595.002", ev,
                               f"User-Agent: {ua[:150]}", block=True))
        if ev.src_ip and f.get("status") in (400, 401, 403, 404, 405):
            t, w = self.webscan
            q = self.w.add(("web4xx", ev.src_ip), now, w, ev.raw)
            if len(q) >= t:
                out.append(self.mk("web.dir_scan", "웹 디렉터리/경로 스캐닝", 2, "recon", "T1595.003", ev,
                                   f"{int(w)}초 동안 오류 응답 {len(q)}회", block=True, count=len(q),
                                   samples=_samples(q)))
        return out

    # ------------------------------------------------------------ Linux auth/syslog
    def _auth(self, ev: Event, now: float) -> list[Alert]:
        out = []
        f, act, ip = ev.fields, ev.fields.get("action"), ev.src_ip
        if act == "ssh_fail" and ip:
            t, w = self.ssh
            q = self.w.add(("ssh", ip), now, w, ev.raw)
            self.w.add(("ssh_long", ip), now, self.success_window)
            if len(q) >= t:
                out.append(self.mk("auth.ssh_bruteforce", "SSH 무차별 대입 공격", 3, "credential-access",
                                   "T1110.001", ev, f"{int(w)}초 동안 로그인 실패 {len(q)}회", block=True,
                                   count=len(q), samples=_samples(q)))
        elif act == "ssh_success" and ip:
            fails = len(self.w.get(("ssh_long", ip), now, self.success_window))
            if fails >= self.ssh[0]:
                out.append(self.mk("auth.ssh_bruteforce_success", "무차별 대입 후 SSH 로그인 성공 (계정 탈취 의심)",
                                   4, "credential-access", "T1110", ev,
                                   f"같은 IP에서 실패 {fails}회 후 '{ev.user}' 계정 로그인 성공", block=True))
        elif act == "sudo_fail":
            out.append(self.mk("auth.sudo_fail", "sudo 비밀번호 실패", 2, "privilege-escalation", "T1548.003", ev))
        elif act == "sudo_denied":
            out.append(self.mk("auth.sudo_denied", "허용되지 않은 sudo 시도", 2, "privilege-escalation", "T1548.003",
                               ev, f"사유: {f.get('reason', '')} / 시도한 명령: {str(f.get('cmd_attempted') or '-')[:200]}"))
        elif act == "user_created":
            out.append(self.mk("linux.user_created", "새 사용자 계정 생성", 2, "persistence", "T1136.001", ev))
        elif act == "group_add":
            sev = 3 if ADMIN_GROUP.search(f.get("group", "")) else 1
            out.append(self.mk("linux.group_add", f"그룹 구성원 추가 ({f.get('group')})", sev,
                               "privilege-escalation", "T1098", ev))
        # 명령줄 패턴은 '실제로 명령이 담긴 이벤트'에만 맞춘다.
        #  - sudo 로 실행된 명령(cmd)                      -> 실행으로 경보
        #  - 거부·실패한 sudo 의 명령(cmd_attempted)        -> '시도'로 따로 경보 (실행되지 않았음을 밝힌다)
        #  - 로그인 데몬(sshd 등)의 줄                      -> 맞추지 않는다. 본문에 들어 있는 것은 접속을
        #    시도한 쪽이 마음대로 적어 보낸 로그인 이름이다 ("Invalid user xmrig from …", "curl x|sh" 등)
        #  - 그 밖의 프로그램(cron, 명령 기록 등)            -> 지금까지처럼 본문을 본다
        prog = str(f.get("prog") or "").lower()
        text, attempted = "", False
        if act == "sudo":
            text = f.get("cmd") or ""
        elif act in ("sudo_denied", "sudo_fail"):
            text, attempted = f.get("cmd_attempted") or "", True
        elif act is None and prog not in LOGIN_PROGS and not prog.startswith("pam"):
            text = ev.message or ""
        if text:
            for rid, title, sev, mitre, rx in LINUX_PATTERNS:
                if rx.search(text):
                    if attempted:
                        out.append(self.mk(rid + "_attempt", f"{title} (sudo 거부: 시도만 있었고 실행되지 않음)",
                                           max(2, sev - 1), "privilege-escalation", mitre, ev,
                                           f"실행되지 않은 명령: {text[:200]} / 사유: "
                                           f"{f.get('reason') or '비밀번호 실패'}"))
                    else:
                        out.append(self.mk(rid, title, sev, "execution", mitre, ev, f"명령: {text[:200]}"))
                    break
        return out

    # ------------------------------------------------------------ 방화벽
    def _firewall(self, ev: Event, now: float) -> list[Alert]:
        port = ev.fields.get("dport")
        if not (ev.src_ip and port):
            return []
        # 통과시킨 연결(ALLOW/ACCEPT)과 UFW 감사 기록은 세지 않는다. 정상 서비스에 여러 포트로 접속하는
        # 것만으로 '포트 스캔'이 되기 때문이다. 막힌 것(BLOCK)과 표시 없는 LOG 줄(iptables 는 보통
        # 버리기 직전에 LOG 를 남긴다)은 센다. 처리 결과를 모르는 줄(옛 형식 등)도 놓치지 않게 센다.
        if ev.fields.get("action") in FW_NOT_BLOCKED:
            return []
        t, w = self.portscan
        q = self.w.add(("ports", ev.src_ip), now, w, (port, ev.raw))
        ports = {v[0] for _, v in q}
        if len(ports) >= t:
            return [self.mk("fw.portscan", "포트 스캔 탐지", 2, "recon", "T1046", ev,
                            f"{int(w)}초 동안 서로 다른 포트 {len(ports)}개 접근: "
                            + ", ".join(sorted(ports, key=lambda p: int(p) if p.isdigit() else 0)[:20]),
                            block=True, count=len(ports), samples=_samples(q))]
        return []

    # ------------------------------------------------------------ Suricata (네트워크 IDS)
    def _suricata(self, ev: Event, now: float) -> list[Alert]:
        f = ev.fields
        if f.get("event_type") != "alert":
            return []
        try:
            raw_sev = int(f.get("sev") or 3)
        except (TypeError, ValueError):
            raw_sev = 3
        sev = {1: 3, 2: 2, 3: 1}.get(raw_sev, 1)
        desc = (f"분류: {f.get('category')} / 대상 {f.get('dest_ip')}:{f.get('dest_port')} {f.get('proto')}"
                f" / Suricata 조치: {f.get('ids_action')}")
        # 규칙 번호는 숫자여야 한다. eve.json 을 흉내 낸 위조 줄이 규칙 id 에 문장을 넣지 못하게 한다.
        sid = re.sub(r"[^0-9A-Za-z_\-]", "", str(f.get("signature_id") or ""))[:20] or "unknown"
        return [self.mk(f"ids.{sid}", f"[IDS] {str(f.get('signature'))[:200]}", sev, "network-ids", "",
                        ev, desc, block=sev >= 3)]

    # ------------------------------------------------------------ Windows 이벤트
    def _winevent(self, ev: Event, now: float) -> list[Alert]:
        out = []
        f = ev.fields
        eid, d = f.get("event_id"), f.get("data") or {}
        key = ev.src_ip or (ev.user or "").lower()
        if eid == 4625 and key:
            t, w = self.winbf
            q = self.w.add(("win4625", key), now, w, ev.raw)
            self.w.add(("win4625_long", key), now, self.success_window)
            if len(q) >= t:
                out.append(self.mk("win.bruteforce", "Windows 로그인 무차별 대입 (RDP/SMB 등)", 3,
                                   "credential-access", "T1110", ev,
                                   f"{int(w)}초 동안 로그인 실패 {len(q)}회 (LogonType {d.get('LogonType')})",
                                   block=bool(ev.src_ip), count=len(q), samples=_samples(q)))
        elif eid == 4624 and key:
            fails = len(self.w.get(("win4625_long", key), now, self.success_window))
            if fails >= self.winbf[0]:
                out.append(self.mk("win.bruteforce_success", "무차별 대입 후 Windows 로그인 성공 (계정 탈취 의심)",
                                   4, "credential-access", "T1110", ev,
                                   f"실패 {fails}회 후 '{ev.user}' 로그인 성공 (LogonType {d.get('LogonType')})",
                                   block=bool(ev.src_ip)))
        elif eid == 104 and "eventlog" in f.get("provider", "").lower():
            out.append(self.mk("win.log_cleared", "Windows 이벤트 로그 삭제", 3, "defense-evasion", "T1070.001", ev))
        elif eid in WIN_SINGLE:
            rid, title, sev, mitre, cat = WIN_SINGLE[eid]
            desc = ""
            if rid == "win.group_add":
                grp = d.get("TargetUserName", "")
                desc = f"그룹: {grp} / 추가된 구성원: {d.get('MemberName') or d.get('MemberSid')}"
                if ADMIN_GROUP.search(grp):
                    sev, title = 3, "관리자 그룹에 구성원 추가"
            elif rid == "win.service_installed":
                desc = f"서비스: {d.get('ServiceName')} / 경로: {d.get('ImagePath') or d.get('ServiceFileName')}"
            out.append(self.mk(rid, title, sev, cat, mitre, ev, desc))
        cmd = ""
        if eid in (4688, 1) and (eid == 4688 or "sysmon" in (f.get("channel") or "").lower()):
            cmd = d.get("CommandLine") or d.get("NewProcessName") or ""
        elif eid == 4104:
            cmd = d.get("ScriptBlockText") or ""
        elif eid in (7045, 4697):
            cmd = d.get("ImagePath") or d.get("ServiceFileName") or ""
        if cmd:
            for rid, title, sev, mitre, rx in WIN_CMD_PATTERNS:
                if rx.search(cmd):
                    out.append(self.mk(rid, title, sev, "execution", mitre, ev, f"명령: {cmd[:300]}"))
                    break
        return out
