import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.sca import CHECKS, SCAContext, SCARunner, run_checks, score  # noqa: E402

R = "HKLM\\"
REG = {
    ("SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", "SMB1"): "REG_DWORD    0x0",
    ("SYSTEM\\CurrentControlSet\\Control\\Terminal Server", "fDenyTSConnections"): "REG_DWORD    0x0",
    ("SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "UserAuthentication"):
        "REG_DWORD    0x1",
    ("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA"): "REG_DWORD    0x1",
    ("SYSTEM\\CurrentControlSet\\Control\\Lsa", "NoLMHash"): "REG_DWORD    0x1",
    ("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoDriveTypeAutoRun"): "REG_DWORD    0xff",
    ("SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging"):
        "REG_DWORD    0x1",
}
NETSH_KO = ("\r\n도메인 프로필 설정: \r\n----\r\n상태                                  사용\r\n\r\n"
            "개인 프로필 설정: \r\n----\r\n상태                                  사용\r\n\r\n"
            "공용 프로필 설정: \r\n----\r\n상태                                  사용\r\n확인됨\r\n")
NETSH_EN_OFF = "Domain Profile Settings:\n----\nState                                 ON\n\nPublic Profile Settings:\n" \
               "----\nState                                 OFF\nOk.\n"
NET_ACCOUNTS_KO = ("최소 암호 사용 기간 (일):                                  0\r\n"
                   "최대 암호 사용 기간 (일):                                  42\r\n"
                   "최소 암호 길이:                                            8\r\n"
                   "잠금 임계값:                                               5\r\n")
NET_ACCOUNTS_EN = ("Minimum password age (days):                          0\nMaximum password age (days):"
                   "                          42\nMinimum password length:                              0\n"
                   "Lockout threshold:                                    Never\n")
NET_USER_KO = "사용자 이름                        Guest\r\n활성 계정                          아니요\r\n"
NET_USER_EN = "User name                    Guest\nAccount active               Yes\n"
AUDIT_KO = ("시스템 감사 정책\r\n범주/하위 범주                            설정\r\n로그온/로그오프\r\n"
            "  로그온                                    성공 및 실패\r\n  로그오프                                  성공\r\n"
            "  계정 잠금                                 감사 안 함\r\n")
AUDIT_EN_BAD = "Logon/Logoff\n  Logon                                   Success\n  Logoff         No Auditing\n"
SC_QC = "SERVICE_NAME: wuauserv\r\n        START_TYPE         : 3   DEMAND_START\r\n"
SC_QUERY_KO = "SERVICE_NAME: wuauserv \r\n        상태               : 4  RUNNING \r\n"
DEFENDER = '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":true}'


class FakeRunner:
    def __init__(self, overrides=None, missing=()):
        self.calls = []
        self.o = overrides or {}
        self.missing = set(missing)

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        assert isinstance(argv, list) and timeout > 0
        if argv[0] in self.missing:
            raise FileNotFoundError(argv[0])
        key = " ".join(argv[:3]) if argv[0] != "powershell.exe" else "powershell"
        if key in self.o:
            v = self.o[key]
            if isinstance(v, Exception):
                raise v
            return v
        if argv[0] == "reg":
            k = argv[2][len(R):]
            v = REG.get((k, argv[4]))
            if v is None:
                return 1, "오류: 시스템이 지정된 레지스트리 키 또는 값을 찾을 수 없습니다."
            return 0, f"\r\n{argv[2]}\r\n    {argv[4]}    {v}\r\n"
        table = {"netsh advfirewall show": (0, NETSH_KO), "net accounts": (0, NET_ACCOUNTS_KO),
                 "net user guest": (0, NET_USER_KO), "auditpol /get /category:*": (0, AUDIT_KO),
                 "sc qc wuauserv": (0, SC_QC), "sc query wuauserv": (0, SC_QUERY_KO),
                 "powershell": (0, DEFENDER)}
        return table.get(key, (1, "unknown"))


def win_ctx(**kw):
    return SCAContext(runner=FakeRunner(**kw), platform="windows")


def by_id(results):
    return {r["id"]: r for r in results}


class TestWindows(unittest.TestCase):
    def test_all_pass_korean(self):
        res = by_id(run_checks(win_ctx()))
        wins = {c.id for c in CHECKS if c.platform == "windows"}
        self.assertEqual(set(res), wins)
        for r in res.values():
            self.assertEqual(r["status"], "pass", r)
            self.assertTrue(r["remediation"])
        self.assertEqual(score(list(res.values())), 100)

    def test_failures_english(self):
        ctx = win_ctx(overrides={
            "netsh advfirewall show": (0, NETSH_EN_OFF), "net accounts": (0, NET_ACCOUNTS_EN),
            "net user guest": (0, NET_USER_EN), "auditpol /get /category:*": (0, AUDIT_EN_BAD),
            "sc qc wuauserv": (0, "START_TYPE         : 4   DISABLED"),
            "powershell": (0, '{"AntivirusEnabled":true,"RealTimeProtectionEnabled":false}'),
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters":
                (0, "    SMB1    REG_DWORD    0x1"),
            "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer":
                (0, "    NoDriveTypeAutoRun    REG_DWORD    0x91"),
            "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System":
                (0, "    EnableLUA    REG_DWORD    0x0"),
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp":
                (0, "    UserAuthentication    REG_DWORD    0x0"),
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa": (0, "    NoLMHash    REG_DWORD    0x0"),
            "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging":
                (1, "ERROR: The system was unable to find the specified registry key or value."),
        })
        res = by_id(run_checks(ctx))
        for cid in ("win.firewall", "win.smb1", "win.rdp_nla", "win.uac", "win.nolmhash", "win.autorun",
                    "win.update", "win.defender", "win.guest", "win.pw_minlen", "win.lockout", "win.audit_logon",
                    "win.ps_logging"):
            self.assertEqual(res[cid]["status"], "fail", res[cid])
        self.assertEqual(score(list(res.values())), 0)
        self.assertIn("0x91", res["win.autorun"]["evidence"])

    def test_errors_never_crash(self):
        ctx = win_ctx(missing={"netsh", "powershell.exe", "auditpol", "sc", "net", "reg"})
        res = run_checks(ctx)
        self.assertTrue(all(r["status"] == "error" for r in res), res)
        self.assertIn("찾을 수 없습니다", res[0]["evidence"])
        self.assertIsNone(score(res))

    def test_audit_needs_admin_and_timeout(self):
        ctx = win_ctx(overrides={
            "auditpol /get /category:*": (1314, "0x00000522 오류 발생:\r\n클라이언트가 필요한 권한을 가지고 있지 않습니다."),
            "powershell": subprocess.TimeoutExpired("powershell", 40),
            "net user guest": (2, "사용자 이름을 찾을 수 없습니다."),
        })
        res = by_id(run_checks(ctx))
        self.assertEqual(res["win.audit_logon"]["status"], "error")
        self.assertIn("관리자", res["win.audit_logon"]["evidence"])
        self.assertEqual(res["win.defender"]["status"], "error")
        self.assertIn("시간", res["win.defender"]["evidence"])
        self.assertEqual(res["win.guest"]["status"], "na")

    def test_smb1_missing_value_driver_present(self):
        ctx = win_ctx(overrides={
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters": (1, "ERROR"),
            "sc query mrxsmb10": (0, "SERVICE_NAME: mrxsmb10\n STATE : 4 RUNNING")})
        self.assertEqual(by_id(run_checks(ctx, only=["win.smb1"]))["win.smb1"]["status"], "fail")
        ctx = win_ctx(overrides={
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters": (1, "ERROR"),
            "sc query mrxsmb10": (1060, "[SC] OpenService 실패 1060")})
        self.assertEqual(by_id(run_checks(ctx, only=["win.smb1"]))["win.smb1"]["status"], "pass")


# ---------------------------------------------------------------- Linux
def st(mode):
    return SimpleNamespace(st_mode=mode)


class FakeFS:
    def __init__(self, files=None, modes=None, tree=None, denied=()):
        self.files, self.modes = files or {}, modes or {}
        self.tree, self.denied = tree or [], set(denied)

    def read(self, p):
        if p in self.denied:
            raise PermissionError(p)
        if p not in self.files:
            raise FileNotFoundError(p)
        return self.files[p]

    def stat(self, p):
        if p not in self.modes:
            raise FileNotFoundError(p)
        return st(self.modes[p])

    def exists(self, p):
        return p in self.files or p in self.modes or any(k.startswith(p + "/") for k in self.files)

    def walk(self, root):
        return iter(self.tree)

    def glob(self, pat):
        import fnmatch
        return [k for k in self.files if fnmatch.fnmatch(k, pat)]


GOOD_FILES = {
    "/etc/ssh/sshd_config": "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
                            "Match User bob\n  PasswordAuthentication yes\n",
    "/etc/ssh/sshd_config.d/10-hard.conf": "PermitRootLogin no\nPasswordAuthentication no\n",
    "/etc/login.defs": "PASS_MAX_DAYS\t90\nPASS_MIN_DAYS 0\n",
    "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Update-Package-Lists "1";\n'
                                           'APT::Periodic::Unattended-Upgrade "1";\n',
    "/etc/shadow": "root:$6$abc:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n",
    "/usr/sbin/auditd": "",
}


def linux_ctx(fs, runner=None):
    return SCAContext(runner=runner or FakeRunner(overrides={"ufw status": (0, "Status: active\n")}),
                      reader=fs.read, stat=fs.stat, exists=fs.exists, walker=fs.walk, globber=fs.glob,
                      platform="linux")


class TestLinux(unittest.TestCase):
    def test_all_pass(self):
        fs = FakeFS(GOOD_FILES, {"/etc/shadow": 0o100640, "/etc/a": 0o100644},
                    tree=[("/etc", [], ["a"])])
        res = by_id(run_checks(linux_ctx(fs)))
        self.assertEqual(set(res), {c.id for c in CHECKS if c.platform == "linux"})
        for r in res.values():
            self.assertEqual(r["status"], "pass", r)

    def test_failures(self):
        files = {
            "/etc/ssh/sshd_config": "PermitRootLogin yes\nProtocol 2,1\n",
            "/etc/login.defs": "PASS_MAX_DAYS 99999\n",
            "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";\n',
            "/etc/shadow": "root:$6$x:1:::::\nguest::19000:0:99999:7:::\n",
        }
        fs = FakeFS(files, {"/etc/shadow": 0o100644, "/etc/a": 0o100666, "/etc/b": 0o100644},
                    tree=[("/etc", [], ["a", "b"])])
        runner = FakeRunner(overrides={"ufw status": (0, "Status: inactive\n"),
                                       "firewall-cmd --state": (252, "not running\n")}, missing={"nft"})
        res = by_id(run_checks(linux_ctx(fs, runner)))
        for cid in ("ssh.root_login", "ssh.password_auth", "ssh.protocol", "linux.pass_max_days",
                    "linux.etc_world_writable", "linux.firewall", "linux.auto_updates", "linux.auditd",
                    "linux.shadow_perms", "linux.empty_password"):
            self.assertEqual(res[cid]["status"], "fail", res[cid])
        self.assertIn("guest", res["linux.empty_password"]["evidence"])
        self.assertIn("/etc/a", res["linux.etc_world_writable"]["evidence"])
        self.assertNotIn("/etc/b", res["linux.etc_world_writable"]["evidence"])

    def test_missing_and_permission(self):
        fs = FakeFS({}, {}, denied={"/etc/shadow"})
        runner = FakeRunner(overrides={"ufw status": (1, "ERROR: You need to be root to run this script")},
                            missing={"firewall-cmd", "nft"})
        res = by_id(run_checks(linux_ctx(fs, runner)))
        self.assertEqual(res["ssh.root_login"]["status"], "na")
        self.assertEqual(res["linux.empty_password"]["status"], "na")
        self.assertEqual(res["linux.shadow_perms"]["status"], "na")
        self.assertEqual(res["linux.firewall"]["status"], "error")
        self.assertIn("권한", res["linux.firewall"]["evidence"])
        self.assertEqual(res["linux.auto_updates"]["status"], "na")
        fs2 = FakeFS({}, {})
        res2 = by_id(run_checks(linux_ctx(fs2, FakeRunner(missing={"ufw", "firewall-cmd", "nft"}))))
        self.assertEqual(res2["linux.firewall"]["status"], "error")

    def test_dnf_automatic(self):
        fs = FakeFS({"/etc/dnf/automatic.conf": "[commands]\napply_updates = yes\n"})
        self.assertEqual(by_id(run_checks(linux_ctx(fs), only=["linux.auto_updates"]))
                         ["linux.auto_updates"]["status"], "pass")


# ---------------------------------------------------------------- Runner
class FakeEngine:
    def __init__(self):
        self.alerts = []

    def raise_alert(self, a):
        self.alerts.append(a)


class TestRunner(unittest.TestCase):
    def test_alert_transitions(self):
        conn, lock, eng = sqlite3.connect(":memory:"), threading.RLock(), FakeEngine()
        state = {"uac": "0x1", "lm": "0x0"}

        def runner(argv, timeout):
            if argv[0] == "reg" and argv[4] == "EnableLUA":
                return 0, f"    EnableLUA    REG_DWORD    {state['uac']}"
            if argv[0] == "reg" and argv[4] == "NoLMHash":
                return 0, f"    NoLMHash    REG_DWORD    {state['lm']}"
            return FakeRunner()(argv, timeout)

        r = SCARunner(conn, lock, eng, interval_hours=24,
                      ctx=SCAContext(runner=runner, platform="windows"), clock=lambda: 1000.0)
        out = r.run()
        self.assertEqual(out["counts"]["fail"], 1)
        self.assertEqual(eng.alerts, [])  # 첫 실행 실패지만 심각도 2 → 경보 없음
        state["uac"] = "0x0"
        r.run()
        self.assertEqual([a.rule_id for a in eng.alerts], ["sca.win.uac"])
        self.assertEqual(eng.alerts[0].severity, 3)
        self.assertIn("조치", eng.alerts[0].description)
        r.run()  # 계속 실패: 새 경보 없음
        self.assertEqual(len(eng.alerts), 1)
        latest = r.latest()
        self.assertEqual(latest["counts"]["fail"], 2)
        self.assertEqual(len(r.history()), 3)
        # 새 Runner(재시작) 에서도 이전 결과를 이어받는다
        r2 = SCARunner(conn, lock, eng, ctx=SCAContext(runner=runner, platform="windows"))
        r2.run()
        self.assertEqual(len(eng.alerts), 1)

    def test_first_run_high_sev_alerts(self):
        conn, lock, eng = sqlite3.connect(":memory:"), threading.RLock(), FakeEngine()
        ctx = win_ctx(overrides={"netsh advfirewall show": (0, NETSH_EN_OFF)})
        SCARunner(conn, lock, eng, ctx=ctx, keep_runs=2).run()
        self.assertEqual([a.rule_id for a in eng.alerts], ["sca.win.firewall"])


if __name__ == "__main__":
    unittest.main()
