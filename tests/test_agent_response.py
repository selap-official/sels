"""에이전트 대응(격리·프로세스 종료), auditd 설정, 수집 자동 찾기, 컨테이너 감시, 풀 모드 테스트.

외부 명령(netsh/nft/iptables/kill/auditctl/docker)은 실행하지 않는다: 명령 목록만 만들거나 가짜 실행기를 주입한다.
python -m unittest tests/test_agent_response.py
"""
import gzip
import importlib.util
import ipaddress
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import uuid
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from fastapi import Depends, FastAPI, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import containers, pki  # noqa: E402
from sels.agent_api import (AgentRegistry, PinError, make_admin_router, make_router,  # noqa: E402
                                validate_kill)
from sels.models import Event  # noqa: E402

_spec = importlib.util.spec_from_file_location("sels_agent_r", os.path.join(ROOT, "agent", "sels_agent.py"))
ag = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ag)

RULES = os.path.join(ROOT, "tools", "auditd", "sels.rules")


class FakeEngine:
    def __init__(self):
        self.events, self.extra_detectors = [], []

    def add_detector(self, d):
        self.extra_detectors.append(d)

    def ingest(self, parser, line, host=None):
        ev = parser(line, host)
        if ev is not None:
            self.ingest_event(ev)

    def ingest_event(self, ev):
        self.events.append(ev)


def proc(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class AgentBase(unittest.TestCase):
    EXTRA = {}

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = {"server_url": "https://127.0.0.1:8787", "state_dir": self.tmp, "agent_id": "ag-0123456789abcdef",
               "secret": "s3cret", "ips": {"enabled": True, "backend": "dryrun"},
               "response": {"isolate": True, "kill": True, "isolate_allow_dns": False}}
        cfg.update(self.EXTRA)
        self.agent = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


# ====================================================================== Windows 이벤트 조회 묶음
class TestWinBatches(unittest.TestCase):
    def test_ids_split_into_batches_of_20(self):
        script = ag.build_ps_script(ag.DEFAULT_WIN_CHANNELS, {})
        spec = json.loads(script.split("@'\n", 1)[1].split("\n'@", 1)[0])
        self.assertEqual({c["name"] for c in spec}, set(ag.DEFAULT_WIN_CHANNELS))
        for c in spec:
            flat = [i for b in c["batches"] for i in b]
            self.assertEqual(flat, ag.DEFAULT_WIN_CHANNELS[c["name"]])
            self.assertTrue(all(0 < len(b) <= 20 for b in c["batches"]), c["name"])
        sec = next(c for c in spec if c["name"] == "Security")
        self.assertGreaterEqual(len(sec["batches"]), 2)
        self.assertIn("-Oldest", script)
        self.assertIn("UserData", script)
        self.assertIn("$max = 1000", script)

    def test_bookmark_passed(self):
        script = ag.build_ps_script({"Security": [4624]}, {"Security": 77})
        self.assertIn('"last": 77', script)


# ====================================================================== 격리
class TestIsolationArgv(unittest.TestCase):
    def nets(self):
        return ag.isolation_networks(["192.0.2.10"], [ipaddress.ip_network("198.51.100.0/24")])

    def test_requires_server(self):
        with self.assertRaises(ValueError):
            ag.isolation_networks([], [])
        with self.assertRaises(ValueError):
            ag.isolation_networks(["not-an-ip"], [])

    def test_complement(self):
        r = ag.complement_ranges([ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("10.0.0.5/32")], 4)
        # 3차 점검: 미지정 주소(0.0.0.0, ::)는 구간에 넣지 않는다. '::-::' 같은 구간은 netsh 가 받지 않을 수 있다.
        self.assertEqual(r, ["0.0.0.1-10.0.0.4", "10.0.0.6-126.255.255.255", "128.0.0.0-255.255.255.255"])
        r6 = ag.complement_ranges([ipaddress.ip_network("::1/128")], 6)
        self.assertEqual(r6, ["::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"])

    def test_windows_never_blocks_server(self):
        argvs = ag.build_isolate_argv("windows", self.nets())
        # 프로토콜을 가리지 않는 주소 전체 차단은 방향마다 하나. 그 밖에 링크 안 주소(이웃 탐색·DHCP 용)에
        # 프로토콜별 차단이 따로 붙는다. 어느 규칙도 허용 주소를 포함하지 않는다.
        self.assertEqual(len([a for a in argvs if not any(x.startswith("protocol=") for x in a)]), 2)
        for a in argvs:
            self.assertEqual(a[:5], ["netsh", "advfirewall", "firewall", "add", "rule"])
            remote = next(x for x in a if x.startswith("remoteip="))[9:]
            for rng in remote.split(","):
                if "-" in rng:
                    lo, hi = (ipaddress.ip_address(x) for x in rng.split("-"))
                else:
                    n = ipaddress.ip_network(rng)
                    lo, hi = n.network_address, n.broadcast_address
                for keep in ("192.0.2.10", "198.51.100.7", "127.0.0.1"):
                    k = ipaddress.ip_address(keep)
                    if lo.version == k.version:
                        self.assertFalse(lo <= k <= hi, (keep, rng))

    def test_nft_allows_before_drop(self):
        argvs = ag.build_isolate_argv("nft", self.nets())
        flat = [" ".join(a) for a in argvs]
        allow = next(i for i, x in enumerate(flat) if "192.0.2.10/32" in x and "saddr" in x)
        drop = next(i for i, x in enumerate(flat) if x.endswith(" in drop"))
        self.assertLess(allow, drop)
        self.assertTrue(all(a[0] == "nft" for a in argvs))
        self.assertTrue(any("policy" in a and "accept" in a for a in argvs))
        self.assertEqual(ag.isolate_cleanup_argv("nft"), [["nft", "delete", "table", "inet", "sels_isolate"]])

    def test_iptables(self):
        argvs = ag.build_isolate_argv("iptables", self.nets())
        # 잠금 대기(-w)가 붙고, 전달 경로(FORWARD) 점프가 마지막에 더해졌다
        self.assertIn(["iptables", "-w", "-A", "SELS_ISO_IN", "-s", "192.0.2.10/32", "-j", "ACCEPT"], argvs)
        self.assertEqual(argvs[-2][:5], ["ip6tables", "-w", "-I", "OUTPUT", "1"])
        self.assertEqual(argvs[-1], ["ip6tables", "-w", "-I", "FORWARD", "1", "-j", "SELS_ISO_FWD"])
        clean = ag.isolate_cleanup_argv("iptables")
        self.assertIn(["iptables", "-w", "-D", "INPUT", "-j", "SELS_ISO_IN"], clean)
        self.assertEqual(ag.build_isolate_argv("dryrun", self.nets()), [])

    def test_parse_allow_too_wide(self):
        with self.assertRaises(ValueError):
            ag.parse_allow(["0.0.0.0/0"], 16, 48)
        self.assertEqual(len(ag.parse_allow(["10.1.0.0/16", "10.1.0.0/16"], 16, 48)), 1)


class TestAgentIsolate(AgentBase):
    def test_dryrun_isolate_and_unisolate(self):
        ok, msg = self.agent.isolate(30, ["10.9.0.0/24"])
        self.assertTrue(ok, msg)
        iso = self.agent.state.get("isolation")
        self.assertIn("127.0.0.1/32", iso["allow"])
        self.assertIn("10.9.0.0/24", iso["allow"])
        self.assertAlmostEqual(iso["expires"], time.time() + 1800, delta=5)
        self.assertTrue(self.agent.status_info()["isolated"])
        ok, _ = self.agent.unisolate("test")
        self.assertTrue(ok)
        self.assertIsNone(self.agent.state.get("isolation"))

    def test_minutes_default_and_cap(self):
        self.agent.isolate(None)
        self.assertAlmostEqual(self.agent.state.get("isolation")["expires"], time.time() + 240 * 60, delta=5)
        self.agent.isolate(10 ** 9)
        self.assertAlmostEqual(self.agent.state.get("isolation")["expires"], time.time() + 7 * 86400, delta=5)
        ok, msg = self.agent.isolate(1, ["0.0.0.0/0"])
        self.assertFalse(ok)
        self.assertIn("넓", msg)

    def test_auto_expire(self):
        self.agent.isolate(5)
        with self.agent.state.lock:
            self.agent.state.data["isolation"]["expires"] = int(time.time()) - 1
        self.agent.expire_blocks()
        self.assertIsNone(self.agent.state.get("isolation"))

    def test_real_backend_runs_argv_and_rolls_back(self):
        self.agent.fw.name = "nft"
        calls = []

        def fake(argv):
            calls.append(argv)
            return proc(1 if argv[-1] == "drop" and argv[-2] == "out" else 0, err=b"denied")
        with mock.patch.object(ag, "_run_argv", side_effect=fake):
            ok, msg = self.agent.isolate(10)
        self.assertFalse(ok)
        self.assertIn("격리 실패", msg)
        self.assertEqual(calls[-1], ["nft", "delete", "table", "inet", "sels_isolate"])  # 되돌림
        self.assertIsNone(self.agent.state.get("isolation"))

    def test_disabled(self):
        self.agent.allow_isolate = False
        ok, msg = self.agent.isolate(10)
        self.assertFalse(ok)
        self.assertIn("response.isolate", msg)

    def test_restore_after_reboot(self):
        self.agent.fw.name = "nft"
        with mock.patch.object(ag, "_run_argv", return_value=proc()):
            self.assertTrue(self.agent.isolate(10)[0])
        with mock.patch.object(ag, "_run_argv", return_value=proc()) as m:
            self.agent.restore_isolation()
        self.assertIn(["nft", "add", "table", "inet", "sels_isolate"], [c.args[0] for c in m.call_args_list])

    def test_dns_servers(self):
        txt = "nameserver 127.0.0.53\nnameserver 192.0.2.53\n# x\nnameserver fe80::1%eth0\n"
        if os.name != "nt":
            self.assertEqual(ag.dns_servers(read=lambda p: txt), ["192.0.2.53", "fe80::1"])


# ====================================================================== 프로세스 종료
class TestKill(AgentBase):
    def test_protected(self):
        for pid in (0, 1, 4):
            with self.assertRaises(ValueError):
                ag.check_kill_target(pid, "x", "/x")
        for name in ("lsass.exe", "C:\\Windows\\System32\\csrss.exe", "systemd", "sshd"):
            with self.assertRaises(ValueError):
                ag.check_kill_target(999, name, "/usr/bin/" + name)
        with self.assertRaises(ValueError):
            ag.check_kill_target(os.getpid(), "python", "/usr/bin/python", (os.getpid(),))
        ag.check_kill_target(999, "xmrig", "/tmp/xmrig")

    def test_argv(self):
        self.assertEqual(ag.build_kill_argv("windows", 1234), ["taskkill", "/PID", "1234", "/F"])
        self.assertEqual(ag.build_kill_argv("posix", 1234), ["kill", "-KILL", "1234"])
        with self.assertRaises(ValueError):
            ag.build_kill_argv("posix", 0)

    def test_image_path(self):
        self.assertEqual(ag.validate_image_path("/tmp/x"), "/tmp/x")
        self.assertEqual(ag.validate_image_path("C:\\Temp\\x.exe"), "C:\\Temp\\x.exe")
        for bad in ("x.exe", "", "/tmp/a\nb", 5):
            with self.assertRaises(ValueError):
                ag.validate_image_path(bad)

    def test_kill_by_pid_live(self):
        self.agent.response_dryrun = False
        info = {"pid": 4321, "name": "xmrig", "exe": "/tmp/xmrig"}
        with mock.patch.object(ag, "proc_info", return_value=info), \
                mock.patch.object(ag, "_run_argv", return_value=proc()) as run:
            ok, msg = self.agent.kill(4321)
        self.assertTrue(ok, msg)
        expect = ag.build_kill_argv("windows" if os.name == "nt" else "posix", 4321)
        run.assert_called_once_with(expect)

    def test_kill_refuses_critical_and_mismatch(self):
        with mock.patch.object(ag, "proc_info", return_value={"pid": 700, "name": "lsass", "exe": "C:\\W\\lsass.exe"}), \
                mock.patch.object(ag, "_run_argv") as run:
            ok, msg = self.agent.kill(700)
            self.assertFalse(ok)
            ok2, msg2 = self.agent.kill(1)
            self.assertFalse(ok2)
        run.assert_not_called()
        # 테스트를 돌리는 프로세스(와 그 부모)의 번호와 겹치면 '에이전트 자신' 으로 거부되므로 겹치지 않는 번호를 쓴다
        pid = next(p for p in (800, 804, 808, 812, 816) if p not in (os.getpid(), os.getppid()))
        with mock.patch.object(ag, "proc_info", return_value={"pid": pid, "name": "a", "exe": "/tmp/a"}):
            ok, msg = self.agent.kill(pid, "/tmp/b")
        self.assertFalse(ok)
        self.assertIn("다릅니다", msg)

    def test_kill_by_image_all_or_nothing(self):
        targets = [{"pid": 10, "name": "bad", "exe": "/tmp/bad"}, {"pid": 11, "name": "sshd", "exe": "/tmp/bad"}]
        with mock.patch.object(ag, "find_processes_by_image", return_value=targets), \
                mock.patch.object(ag, "_run_argv") as run:
            ok, msg = self.agent.kill(None, "/tmp/bad")
        self.assertFalse(ok)
        run.assert_not_called()

    def test_dryrun_and_disabled(self):
        with mock.patch.object(ag, "proc_info", return_value={"pid": 50, "name": "x", "exe": "/x"}), \
                mock.patch.object(ag, "_run_argv") as run:
            ok, msg = self.agent.kill(50)
        self.assertTrue(ok)
        self.assertIn("[dryrun]", msg)
        run.assert_not_called()
        self.agent.allow_kill = False
        self.assertFalse(self.agent.kill(50)[0])

    def test_signed_command_dispatch(self):
        now = int(time.time())
        cmd = {"id": 5, "agent_id": self.agent.agent_id, "type": "isolate_host", "minutes": 15, "reason": "t",
               "allow": [], "created": now, "expires": now + 60}
        item = {"cmd": cmd, "sig": ag.sign_command("s3cret", cmd)}
        reports = []
        self.agent.handle_commands([item], lambda *a: reports.append(a))
        self.assertTrue(reports[0][1], reports)
        self.assertTrue(self.agent.state.get("isolation"))
        self.agent.handle_commands([item], lambda *a: reports.append(a))  # 재전송은 무시
        self.assertEqual(len(reports), 1)


# ====================================================================== auditd
class TestAuditd(unittest.TestCase):
    def test_rules_file_well_formed(self):
        with open(RULES, encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertGreater(len(lines), 40)
        for ln in lines:
            self.assertTrue(ln.startswith(("-w ", "-a ", "-b ", "-f ", "--backlog_wait_time")), ln)
            if ln.startswith(("-w ", "-a ")):
                self.assertRegex(ln, r"-k sels_[a-z_0-9]+$")
        self.assertNotIn("-D", lines)  # 다른 규칙을 지우지 않음
        self.assertTrue(any("execve" in ln and "auid>=1000" in ln for ln in lines))

    def test_render_filters(self):
        text = "\n".join(["-w /etc/passwd -p wa -k a", "-w /nope/x -p wa -k b", "-w /missingdir/ -p wa -k c",
                          "-w /sbin/auditctl -p x -k d", "-w /usr/sbin/auditctl -p x -k d",
                          "-a always,exit -F arch=b64 -S execve -F uid=www-data -k w",
                          "-a always,exit -F arch=b64 -S execve -F uid=nginx -k w",
                          "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=unset -k e"])
        out, skipped = ag.render_audit_rules(
            text, exists=lambda p: p in ("/etc", "/sbin", "/usr/sbin"), user_exists=lambda u: u == "www-data",
            realpath=lambda p: p.replace("/usr/sbin", "/sbin"))
        self.assertIn("/etc/passwd", out)
        self.assertNotIn("/nope", out)
        self.assertNotIn("/missingdir", out)
        self.assertEqual(out.count("auditctl"), 1)
        self.assertIn("uid=www-data", out)
        self.assertNotIn("uid=nginx", out)
        self.assertIn("auid>=1000", out)
        self.assertEqual(len(skipped), 4)

    def test_install_argv(self):
        self.assertEqual(ag.auditd_install_argv(lambda c: "/x" if c == "auditctl" else None), [])
        self.assertEqual(ag.auditd_install_argv(lambda c: "/x" if c == "apt-get" else None)[-1],
                         ["apt-get", "install", "-y", "-q", "auditd"])
        self.assertEqual(ag.auditd_install_argv(lambda c: "/x" if c == "dnf" else None),
                         [["dnf", "install", "-y", "-q", "audit"]])
        self.assertEqual(ag.auditd_install_argv(lambda c: "/x" if c == "yum" else None)[0][0], "yum")
        with self.assertRaises(RuntimeError):
            ag.auditd_install_argv(lambda c: None)

    def test_setup_with_fake_runner(self):
        tmp = tempfile.mkdtemp()
        try:
            dest = os.path.join(tmp, "rules.d", "sels.rules")
            calls = []
            have = {"apt-get", "systemctl", "augenrules"}
            ok, msgs = ag.setup_auditd(RULES, dest, run=lambda a: calls.append(a) or proc(),
                                       which=lambda c: "/x" if c in have else None,
                                       exists=lambda p: True, user_exists=lambda u: True, system="Linux")
            self.assertTrue(ok, msgs)
            self.assertEqual(calls[1], ["apt-get", "install", "-y", "-q", "auditd"])
            self.assertEqual(calls[-1], ["augenrules", "--load"])
            with open(dest, encoding="utf-8") as f:
                self.assertIn("sels_exec", f.read())
            self.assertFalse(ag.setup_auditd(RULES, dest, run=lambda a: proc(), system="Windows")[0])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_service_text_mentions_auditd(self):
        self.assertIn("--setup-auditd", ag.service_text("/etc/a.json", "linux"))
        self.assertNotIn("--setup-auditd", ag.service_text("/etc/a.json", "linux", auditd=False))

    def test_installer_calls_setup(self):
        with open(os.path.join(ROOT, "tools", "install_linux.sh"), encoding="utf-8") as f:
            sh = f.read()
        self.assertIn("--setup-auditd", sh)
        self.assertIn("--no-auditd", sh)


# ====================================================================== 자동 찾기
class TestDetect(unittest.TestCase):
    def test_linux(self):
        have = {"/var/log/secure", "/var/log/nginx/access.log", "/var/log/audit/audit.log", "/var/run/docker.sock"}
        out = ag.detect_sources("Linux", exists=lambda p: p in have, which=lambda c: "/usr/bin/docker")
        self.assertIn({"type": "file", "kind": "auth", "path": "/var/log/secure"}, out)
        self.assertIn({"type": "file", "kind": "auditd", "path": "/var/log/audit/audit.log"}, out)
        self.assertIn({"type": "docker"}, out)
        out2 = ag.detect_sources("Linux", exists=lambda p: p == "/run/systemd/journal", which=lambda c: None)
        self.assertEqual(out2[0]["type"], "journald")

    def test_windows(self):
        out = ag.detect_sources("Windows", exists=lambda p: False, which=lambda c: None)
        self.assertEqual(out, [{"type": "winevent", "interval": 10}])

    def test_resolve(self):
        det = lambda: [{"type": "file", "kind": "auth", "path": "/a"}, {"type": "docker"}]  # noqa: E731
        self.assertEqual(ag.resolve_sources(None, det), det())
        self.assertEqual(ag.resolve_sources("auto", det), det())
        mixed = ag.resolve_sources([{"type": "file", "kind": "auth", "path": "/a"}, {"type": "auto"}], det)
        self.assertEqual(mixed, [{"type": "file", "kind": "auth", "path": "/a"}, {"type": "docker"}])
        self.assertEqual(ag.resolve_sources([{"type": "docker"}], det), [{"type": "docker"}])


# ====================================================================== 컨테이너
def dev(action, insp=None, attrs=None, cid="c0ffee"):
    a = {"name": "web", "image": "nginx:1"}
    a.update(attrs or {})
    return json.dumps({"event": {"Type": "container", "Action": action, "time": 1700000000,
                                 "Actor": {"ID": cid, "Attributes": a}}, "inspect": insp})


INSPECT = [{"Name": "/web", "Config": {"Image": "nginx:1", "User": ""},
            "HostConfig": {"Privileged": True, "CapAdd": None, "PidMode": "host", "NetworkMode": "bridge",
                           "Binds": ["/var/run/docker.sock:/var/run/docker.sock", "/etc:/host/etc:ro"]},
            "Mounts": [{"Source": "/", "Destination": "/host", "RW": True}]}]


class TestContainers(unittest.TestCase):
    def rules(self, line):
        ev = containers.parse_line(line, "h1")
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source, "container")
        return {a.rule_id for a in containers.ContainerDetector().process(ev)}

    def test_inspect_summary_same_as_agent(self):
        self.assertEqual(containers.inspect_summary(INSPECT), ag.docker_inspect_summary(INSPECT))

    def test_dangerous_start(self):
        r = self.rules(dev("start", containers.inspect_summary(INSPECT)))
        self.assertTrue({"container.privileged", "container.docker_socket", "container.host_root_mount",
                         "container.sensitive_mount", "container.host_pid"} <= r, r)

    def test_benign(self):
        insp = containers.inspect_summary([{"Name": "/w", "Config": {"Image": "nginx", "User": "nginx"},
                                            "HostConfig": {"Binds": ["/srv/www:/usr/share/nginx/html:ro"]}}])
        self.assertEqual(self.rules(dev("start", insp)), set())
        self.assertEqual(self.rules(dev("exec_start: sh -c curl -f localhost", {"user": ""})), set())

    def test_root_shell(self):
        self.assertIn("container.root_shell", self.rules(dev("exec_start: bash ", {"user": ""})))
        self.assertIn("container.root_shell", self.rules(dev("exec_start: /bin/sh -i", {"user": "0:0"})))
        self.assertNotIn("container.root_shell", self.rules(dev("exec_start: bash", {"user": "app"})))

    def test_miner_and_caps(self):
        self.assertIn("container.miner", self.rules(dev("start", {}, {"image": "evil/xmrig:latest"})))
        self.assertIn("container.dangerous_caps", self.rules(dev("start", {"cap_add": ["SYS_ADMIN"]})))

    def test_raw_docker_event(self):
        raw = json.dumps({"Type": "container", "Action": "start", "Actor": {"ID": "x", "Attributes": {"image": "a"}}})
        self.assertEqual(containers.parse_line(raw).fields["action"], "start")
        self.assertIsNone(containers.parse_line("{bad"))
        self.assertIsNone(containers.parse_line(json.dumps({"Type": "network", "Action": "connect"})))

    def test_server_collector_handle(self):
        eng = FakeEngine()
        col = containers.DockerCollector({}, eng, run=lambda argv: proc(0, json.dumps(INSPECT).encode()))
        raw = json.dumps({"Type": "container", "Action": "start", "time": 5, "Actor": {"ID": "abc", "Attributes": {}}})
        ev = col.handle_line(raw.encode())
        self.assertTrue(ev.fields["privileged"])
        self.assertEqual(col.argv()[-2:], ["--since", "6"])
        self.assertIsNone(col.handle_line(json.dumps({"Type": "container", "Action": "health_status: healthy",
                                                      "Actor": {"ID": "abc"}})))
        self.assertIs(containers.ensure_detector(eng), containers.ensure_detector(eng))
        self.assertEqual(len(eng.extra_detectors), 1)

    def test_agent_docker_source(self):
        src = ag.DockerSource(ag.Sink(), None, run=lambda argv: proc(0, json.dumps(INSPECT).encode()))
        item = src.handle({"Type": "container", "Action": "start", "Actor": {"ID": "abc", "Attributes":
                                                                            {"name": "w", "image": "i", "x": "y"}}})
        self.assertEqual(item["kind"], "container")
        ev = containers.parse_line(item["line"], "h")
        self.assertTrue(ev.fields["privileged"])
        self.assertIsNone(src.handle({"Type": "container", "Action": "health_status: ok", "Actor": {"ID": "a"}}))


# ====================================================================== 서버: 명령·관리 API
class ServerBase(unittest.TestCase):
    CFG = {"agents": {"rate_limit_requests_per_min": 1000, "pull_interval": 0, "isolation_allow": ["10.20.0.0/16"]},
           "ips": {"mode": "manual", "backend": "dryrun"}}

    def setUp(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.engine = FakeEngine()
        self.reg = AgentRegistry(self.conn, threading.RLock(), cfg=self.CFG)
        self.audits = []
        app = FastAPI()
        app.include_router(make_router(self.reg, self.engine, None, self.CFG))

        def dep(request: Request):
            return True
        app.include_router(make_admin_router(self.reg, [Depends(dep)], [Depends(dep)],
                                             audit=lambda req, *a: self.audits.append(a)))
        self.client = TestClient(app)
        tok = self.reg.create_enroll_token(3600)["token"]
        d = self.client.post("/api/agent/enroll", json={"enroll_token": tok, "hostname": "web01"}).json()
        self.aid, self.secret = d["agent_id"], d["secret"]


class TestServerCommands(ServerBase):
    def test_container_kind_routed(self):
        self.assertEqual(len(self.engine.extra_detectors), 1)  # ContainerDetector 자동 연결
        body = gzip.compress(json.dumps({"events": [{"kind": "container", "line": dev("start", {})},
                                                    {"kind": "container", "line": "nope"}]}).encode())
        ts, nonce = int(time.time()), uuid.uuid4().hex
        h = {"X-Agent-Id": self.aid, "X-Timestamp": str(ts), "X-Nonce": nonce, "Content-Encoding": "gzip",
             "X-Signature": ag.sign_request(self.secret, "POST", "/api/agent/ingest", ts, nonce, body)}
        r = self.client.post("/api/agent/ingest", content=body, headers=h).json()
        self.assertEqual((r["accepted"], r["rejected"]), (1, 1))
        ev = self.engine.events[0]
        self.assertEqual((ev.source, ev.host, ev.fields["agent_id"]), ("container", "web01", self.aid))

    def test_isolate_api_signed_and_audited(self):
        r = self.client.post(f"/api/agents/{self.aid}/isolate", json={"minutes": 30, "reason": "랜섬웨어"}).json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["allow"], ["10.20.0.0/16"])
        self.assertEqual(self.audits[-1][0], "agent.isolate")
        item = self.reg.pending_commands(self.aid)[0]
        ok, why, cmd = ag.verify_command(self.secret, item, self.aid, time.time(), {})
        self.assertTrue(ok, why)
        self.assertEqual((cmd["type"], cmd["minutes"]), ("isolate_host", 30))
        r = self.client.post(f"/api/agents/{self.aid}/isolate", json={"minutes": 99999}).json()
        self.assertFalse(r["ok"])
        self.assertFalse(self.audits[-1][3])
        r = self.client.post(f"/api/agents/{self.aid}/unisolate", json={}).json()
        self.assertTrue(r["ok"])
        self.assertEqual(self.audits[-1][0], "agent.unisolate")

    def test_kill_api(self):
        r = self.client.post(f"/api/agents/{self.aid}/kill", json={"pid": 4321}).json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["pid"], 4321)
        r = self.client.post(f"/api/agents/{self.aid}/kill", json={"image": "C:\\Temp\\evil.exe"}).json()
        self.assertTrue(r["ok"], r)
        for bad in ({"pid": 4}, {"pid": 1}, {"image": "lsass.exe"}, {"image": "C:\\Windows\\System32\\lsass.exe"},
                    {}):
            r = self.client.post(f"/api/agents/{self.aid}/kill", json=bad).json()
            self.assertFalse(r["ok"], bad)
        self.assertEqual([a[0] for a in self.audits].count("agent.kill"), 7)
        items = self.reg.pending_commands(self.aid)
        for it in items:
            self.assertTrue(ag.verify_command(self.secret, it, self.aid, time.time(), {})[0])

    def test_validate_kill(self):
        self.assertEqual(validate_kill("12", None), {"pid": 12})
        with self.assertRaises(ValueError):
            validate_kill(True, None)
        with self.assertRaises(ValueError):
            validate_kill(None, "/usr/sbin/sshd")

    def test_block_command_shape_unchanged(self):
        self.reg.queue_command(self.aid, "block_ip", {"ip": "203.0.113.9", "minutes": 5})
        cmd = self.reg.pending_commands(self.aid)[0]["cmd"]
        self.assertEqual(set(cmd), {"id", "agent_id", "type", "ip", "minutes", "reason", "created", "expires"})

    def test_pull_admin_validation(self):
        r = self.client.post("/api/agents/pull-register", json={"hostname": "dmz1", "url": "http://x:1",
                                                                  "fingerprint": "AA"}).json()
        self.assertFalse(r["ok"])
        fp = "ab" * 32
        r = self.client.post("/api/agents/pull-register", json={"hostname": "dmz1", "url": "https://10.0.0.9",
                                                                  "fingerprint": fp}).json()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["pull_url"], "https://10.0.0.9:8788")
        self.assertEqual(r["pull_fp"], ":".join(["AB"] * 32))
        a = next(x for x in self.reg.list_agents() if x["id"] == r["agent_id"])
        self.assertEqual(a["mode"], "pull")
        self.assertNotIn("secret", a)
        r2 = self.client.post(f"/api/agents/{self.aid}/pull", json={"url": "https://h:9/x", "fingerprint": fp}).json()
        self.assertFalse(r2["ok"])
        self.assertTrue(self.client.post(f"/api/agents/{self.aid}/pull", json={}).json()["ok"])
        self.assertEqual({a[0] for a in self.audits}, {"agent.pull_register", "agent.pull"})


# ====================================================================== 풀 모드 (진짜 HTTPS, 같은 프로세스 안)
class TestPull(ServerBase):
    @classmethod
    def setUpClass(cls):
        cls.tls = tempfile.mkdtemp()
        key = pki.RSAKey.generate(2048)
        der = pki.self_signed_cert(key, "agent", ["127.0.0.1", "localhost"])
        cls.cert, cls.key = os.path.join(cls.tls, "c.pem"), os.path.join(cls.tls, "k.pem")
        with open(cls.cert, "w") as f:
            f.write(pki.pem("CERTIFICATE", der))
        with open(cls.key, "w") as f:
            f.write(key.pkcs1_pem())
        cls.fp = pki.fingerprint(der)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tls, ignore_errors=True)

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        reg = self.reg.register_pull_agent("dmz1", "https://127.0.0.1:1", self.fp)
        self.paid = reg["agent_id"]
        cfg = {"server_url": "https://127.0.0.1:8787", "state_dir": self.tmp, "mode": "pull",
               "agent_id": reg["agent_id"], "secret": reg["secret"], "ips": {"enabled": True, "backend": "dryrun"},
               "response": {"isolate": True, "isolate_allow_dns": False},
               "listen": {"host": "127.0.0.1", "port": 0, "cert_file": self.cert, "key_file": self.key}}
        self.agent = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))
        self.srv = self.agent.start_listener()
        self.reg.set_pull(self.paid, f"https://127.0.0.1:{self.srv.server_address[1]}", self.fp)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def row(self):
        return next(a for a in self.reg.pull_agents() if a["id"] == self.paid)

    def test_exchange_events_commands_ack(self):
        auth = "Dec  2 10:00:00 dmz1 sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2"
        self.agent.sink.put({"kind": "auth", "line": auth}, ("file:/var/log/auth.log", {"pos": 10}))
        self.reg.queue_command(self.paid, "isolate_host", {"minutes": 20})
        r = self.reg.pull_once(self.row())
        self.assertEqual((r["accepted"], r["commands_sent"], r["results"]), (1, 1, 1), r)
        self.assertEqual(self.engine.events[0].host, "dmz1")
        self.assertIn("127.0.0.1/32", self.agent.state.get("isolation")["allow"])  # 서버 주소는 격리 중에도 허용
        self.assertEqual(self.reg.list_commands(self.paid)[0]["status"], "done")
        self.assertEqual(self.agent.state.get("checkpoints"), {})  # 아직 확인(ack) 전
        r2 = self.reg.pull_once(self.row())  # ack -> 수집 위치 저장, 같은 배치는 다시 처리 안 함
        self.assertEqual(r2["accepted"], 0)
        self.assertEqual(self.agent.state.get("checkpoints")["file:/var/log/auth.log"], {"pos": 10})
        self.assertEqual(len(self.engine.events), 1)
        info = next(a for a in self.reg.list_agents() if a["id"] == self.paid)
        self.assertTrue(info["online"])
        self.assertTrue(info["isolated"])

    def test_unacked_batch_resent_not_duplicated(self):
        self.agent.sink.put({"kind": "auth", "line": "Dec  2 10:00:00 h sshd[1]: Accepted password for a from "
                                                     "198.51.100.1 port 1 ssh2"}, None)
        self.reg.pull_once(self.row())
        self.reg._pull_state[self.paid]["last_batch"] = None  # 서버 재시작으로 ack 를 잃음
        self.reg.pull_once(self.row())
        self.assertEqual(len(self.engine.events), 2)  # 재전송은 되지만(유실 없음)
        self.reg.pull_once(self.row())
        self.assertEqual(len(self.engine.events), 2)  # 확인 후에는 새 배치

    def test_wrong_fingerprint(self):
        row = dict(self.row(), pull_fp=":".join(["00"] * 32))
        with self.assertRaises(PinError):
            self.reg.pull_once(row)
        res = self.reg.pull_all()
        self.assertNotIn("error", res[0])

    def test_wrong_secret_and_replay(self):
        with self.assertRaises(RuntimeError):
            self.reg.pull_once(dict(self.row(), secret="bad"))
        body = b"{}"
        ts, nonce = int(time.time()), uuid.uuid4().hex
        h = {"X-Agent-Id": self.paid, "X-Timestamp": str(ts), "X-Nonce": nonce,
             "X-Signature": ag.sign_request(self.agent.secret, "SRV", ag.PULL_PATH, ts, nonce, body)}
        self.assertEqual(self.agent.pull_exchange("127.0.0.1", h, body)[0], 200)
        self.assertEqual(self.agent.pull_exchange("127.0.0.1", h, body)[0], 401)  # 같은 nonce
        h2 = dict(h, X_Nonce="x")
        h2["X-Nonce"] = uuid.uuid4().hex
        h2["X-Signature"] = ag.sign_request(self.agent.secret, "SRV", ag.PULL_PATH, ts, h2["X-Nonce"], body)
        self.assertEqual(self.agent.pull_exchange("192.0.2.99", h2, body)[0], 403)  # 허용 안 된 주소
        # 에이전트 자신의 푸시 서명("POST")으로는 풀 요청을 흉내낼 수 없음
        h3 = dict(h, **{"X-Nonce": uuid.uuid4().hex})
        h3["X-Signature"] = ag.sign_request(self.agent.secret, "POST", ag.PULL_PATH, ts, h3["X-Nonce"], body)
        self.assertEqual(self.agent.pull_exchange("127.0.0.1", h3, body)[0], 401)

    def test_fingerprint_helper(self):
        self.assertEqual(ag.cert_fingerprint_pem(self.cert), self.fp)


if __name__ == "__main__":
    unittest.main()
