"""3차 점검 지적 수정 확인 (agent/sels_agent.py, sels/firewall.py).

1 Windows 격리 주소 구간(미지정 주소, a-a 구간)   2 격리 명령 수·뒤에서 이어 넣기·시간 한도
3 링크 안 주소(fe80::/10)의 격리 예외            4 리눅스 격리의 DHCPv6·ICMPv6 오류 알림
5 격리 주기 점검과 다시 걸기                      6 iptables 점검(전달 경로·나가는 쪽), 서버 unblock
7 _ips_in 의 IPv6 대역                            8 journald 시각 오류·커서·프로세스 정리
9 에이전트 Windows 이벤트 수집 (자기 스크립트 블록, 창 없음, 오류 기록, 채널별 재시도)

외부 명령(netsh/nft/iptables/powershell/journalctl)은 실행하지 않는다: 명령 목록만 만들거나 가짜 실행기를 넣는다.
python -m unittest tests/test_audit3_fw.py
"""
import contextlib
import importlib.util
import io
import ipaddress
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from sels import firewall as srv  # noqa: E402

_spec = importlib.util.spec_from_file_location("sels_agent_audit3", os.path.join(ROOT, "agent", "sels_agent.py"))
ag = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ag)

SOC4, SOC6, DNS4, DNS6, DHCP = "192.0.2.10", "2001:db8::10", "192.0.2.53", "2001:db8::53", "192.0.2.1"
V4, V6 = "203.0.113.9", "2001:db8:1:2::5"
LOG = "sels-agent"


def proc(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def patched(fake):
    return mock.patch.object(ag, "_run_argv", side_effect=fake)


def net(x):
    return ipaddress.ip_network(x)


@contextlib.contextmanager
def no_warnings(test):
    """이 안에서는 에이전트가 경고 이상을 남기지 않아야 한다."""
    seen = []
    h = logging.Handler(logging.WARNING)
    h.emit = lambda rec: seen.append(rec.getMessage())
    lg = logging.getLogger(LOG)
    lg.addHandler(h)
    try:
        yield
    finally:
        lg.removeHandler(h)
    test.assertEqual(seen, [])


def snapshot(chains):
    """체인 내용 비교용 (같은 체인 안의 규칙 순서는 보지 않는다)."""
    return json.dumps({t: {c: sorted(map(str, r)) for c, r in ch.items()} for t, ch in chains.items()}, sort_keys=True)


def win_rules(extra=(), dns=(DNS4, DNS6), dhcp=(DHCP,), listen_port=8788, soc=(SOC4, SOC6)):
    open_nets, scoped = ag.isolation_plan(list(soc), 8787, [net(x) for x in extra], list(dns), listen_port, list(dhcp))
    return ag.build_isolate_argv("windows", open_nets, scoped)


def remote_tokens(argv):
    return next(x for x in argv if x.startswith("remoteip="))[9:].split(",")


def token_bounds(tok):
    if "-" in tok:
        lo, hi = (ipaddress.ip_address(x) for x in tok.split("-"))
        return lo, hi
    n = ipaddress.ip_network(tok)
    return n.network_address, n.broadcast_address


def covers(argv, ip):
    k = ipaddress.ip_address(ip)
    for tok in remote_tokens(argv):
        lo, hi = token_bounds(tok)
        if lo.version == k.version and lo <= k <= hi:
            return True
    return False


class AgentBase(unittest.TestCase):
    URL = "https://192.0.2.10:8787"
    RESP = {}

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        resp = {"isolate": True, "kill": True, "isolate_allow_dns": False}
        resp.update(self.RESP)
        cfg = {"server_url": self.URL, "state_dir": self.tmp, "agent_id": "ag-0123456789abcdef",
               "secret": "s3cret", "ips": {"enabled": True, "backend": "dryrun"}, "response": resp}
        self.agent = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))

    def wait_soft(self):
        t = self.agent._iso_thread
        if t is not None:
            t.join(10)
            self.assertFalse(t.is_alive())


# ====================================================================== 1번: 주소 구간
class TestWindowsRanges(unittest.TestCase):
    PLANS = ({}, {"extra": ("198.51.100.0/24",)}, {"dns": ()}, {"dhcp": ()}, {"soc": (SOC4,)},
             {"extra": ("::2/128", "0.0.0.1/32")}, {"extra": ("fe80::1/128",)}, {"dns": ("fe80::1",)})

    def test_no_unspecified_address_and_no_single_address_range(self):
        for kw in self.PLANS:
            for argv in win_rules(**kw):
                for tok in remote_tokens(argv):
                    parts = tok.split("/")[0].split("-")
                    self.assertTrue(len(parts) == 1 or parts[0] != parts[1], (kw, tok))        # a-a 꼴이 없다
                    for p in parts:
                        self.assertFalse(ipaddress.ip_address(p).is_unspecified, (kw, tok))    # 0.0.0.0, :: 이 없다
                    lo, hi = token_bounds(tok)
                    self.assertLessEqual(lo, hi)

    def test_complement_starts_after_unspecified_and_prints_single_address(self):
        self.assertEqual(ag.complement_ranges([net("::1/128")], 6), ["::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"])
        self.assertEqual(ag.complement_ranges([net("127.0.0.0/8")], 4),
                         ["0.0.0.1-126.255.255.255", "128.0.0.0-255.255.255.255"])
        # 허용 대역 사이에 주소가 하나만 남으면 구간이 아니라 주소 하나로 적는다
        self.assertEqual(ag.complement_ranges([net("::1/128"), net("::3/128")], 6)[:1], ["::2"])
        self.assertEqual(ag.complement_ranges([net("0.0.0.0/32"), net("0.0.0.2/31")], 4)[0], "0.0.0.1")
        self.assertEqual(ag.complement_ranges([net("0.0.0.0/0")], 4), [])

    def test_everything_but_the_unspecified_address_is_still_covered(self):
        wide = win_rules()[:2]
        for a in wide:
            self.assertFalse(any(x.startswith("protocol=") for x in a))
            for ip in ("0.0.0.1", "8.8.8.8", "255.255.255.254", "::2", "2606:4700::1", "fec0::1", "ff05::2"):
                self.assertTrue(covers(a, ip), ip)
            for ip in ("0.0.0.0", "::", "::1", "127.0.0.1", SOC4, SOC6):
                self.assertFalse(covers(a, ip), ip)


# ====================================================================== 2번: 명령 수, 뒤에서 이어 넣기, 시간 한도
class TestWindowsCommandCount(unittest.TestCase):
    def test_hard_rules_are_few_and_soft_rules_come_last(self):
        r = win_rules(extra=("198.51.100.0/24",))
        soft = [ag.isolate_soft(a) for a in r]
        hard = [a for a, s in zip(r, soft) if not s]
        self.assertTrue(all(soft[soft.index(True):]))
        self.assertEqual(len(hard), 24)                        # 예전 44개: 허용 포트가 같은 주소는 한 규칙으로 묶었다
        self.assertEqual(len(r) - len(hard), 122)              # netsh 는 규칙 하나에 프로토콜·ICMP 종류·방향을 하나씩만 받는다
        self.assertEqual(len({tuple(a) for a in r}), len(r))   # 같은 규칙을 두 번 넣지 않는다

    def test_same_ports_share_one_rule(self):
        r = win_rules()
        tcp_out = [a for a in r if "protocol=tcp" in a and "dir=out" in a]
        by = {tuple(remote_tokens(a)): a for a in tcp_out}
        self.assertIn("remoteport=0-8786,8788-65535", by[(SOC4, SOC6)])
        self.assertIn("remoteport=0-52,54-65535", by[(DNS4, DNS6)])
        self.assertEqual(len(tcp_out), 4)
        # 포트가 다른 주소는 묶지 않는다
        self.assertFalse(any(SOC4 in remote_tokens(a) and DNS4 in remote_tokens(a) for a in tcp_out))


class Netsh:
    """netsh advfirewall firewall add/delete/show rule 흉내. 규칙을 이름으로 모아 둔다."""

    def __init__(self):
        self.rules, self.calls = [], []
        self.gate = None          # 주면 뒤에서 넣는 규칙(soft)을 이 신호가 켜질 때까지 붙잡아 둔다
        self.fail = lambda argv: False
        self.delay = 0.0

    def names(self, name):
        return [a for a in self.rules if a[5] == "name=" + name]

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[0] != "netsh":
            return proc()
        verb, name = argv[3], argv[5][5:]
        if verb == "add":
            if ag.isolate_soft(argv):
                if self.gate is not None:
                    self.gate.wait(10)
                if self.delay:
                    time.sleep(self.delay)
            if self.fail(argv):
                return proc(1, err=b"bad")
            self.rules.append(list(argv))
            return proc()
        have = self.names(name)
        if not have:
            return proc(1, out=b"No rules match the specified criteria.")
        if verb == "delete":
            self.rules = [a for a in self.rules if a[5] != "name=" + name]
            return proc()
        return proc(out=b"".join(b"Rule Name:  %s\r\nEnabled: Yes\r\n\r\n" % name.encode() for _ in have))


class TestAgentWindowsBackground(AgentBase):
    def setUp(self):
        super().setUp()
        self.agent.fw.name = "windows"
        self.f = Netsh()
        for p in (patched(self.f), mock.patch.object(ag, "dhcp_servers", return_value=[DHCP])):
            p.start()
            self.addCleanup(p.stop)

    def test_command_returns_after_hard_rules_and_soft_rules_follow(self):
        self.f.gate = threading.Event()
        t0 = time.monotonic()
        ok, msg = self.agent.isolate(10)
        self.assertTrue(ok, msg)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIn("이어서 넣는 중", msg)                    # 결과에 '아직 넣는 중'이라고 남는다
        adds = [c for c in self.f.calls if c[3:4] == ["add"]]
        self.assertFalse(any(ag.isolate_soft(a) for a in adds[:-1]))           # 붙잡힌 첫 soft 규칙 말고는 hard 뿐
        hard = [a for a in self.f.rules]
        self.assertTrue(hard and not any(ag.isolate_soft(a) for a in hard))
        info = self.agent.status_info()
        self.assertTrue(info["isolated"])
        self.assertGreater(info["isolation_pending"], 100)
        self.assertIsNone(self.agent.verify_isolation())       # 규칙을 넣는 중에는 점검을 건너뛴다 (기다리지 않는다)
        self.f.gate.set()
        self.wait_soft()
        info = self.agent.status_info()
        self.assertEqual((info["isolation_pending"], info["isolation_soft_failed"]), (0, 0))
        self.assertEqual(len(self.f.rules), len(hard) + 116)   # 서버 주소가 IPv4 하나뿐인 기본 계획의 soft 규칙 수

    def test_soft_failures_are_counted_not_fatal(self):
        self.f.fail = lambda argv: "protocol=47" in argv
        with self.assertLogs(LOG, "WARNING") as lg:
            ok, _ = self.agent.isolate(10)
            self.wait_soft()
        self.assertTrue(ok)
        self.assertEqual(self.agent.status_info()["isolation_soft_failed"], 2)
        self.assertTrue(any("2건" in m for m in lg.output))

    def test_unisolate_stops_the_background_thread_and_leaves_nothing(self):
        self.f.delay = 0.01
        self.assertTrue(self.agent.isolate(10)[0])
        ok, _ = self.agent.unisolate("test")
        self.assertTrue(ok)
        self.wait_soft()
        self.assertEqual(self.f.rules, [])                     # 해제 뒤에 들어간 규칙이 없다
        verbs = [c[3] for c in self.f.calls if c[0] == "netsh"]
        last_delete = len(verbs) - 1 - verbs[::-1].index("delete")
        self.assertNotIn("add", verbs[last_delete:])
        self.assertLess(sum(1 for c in self.f.calls if c[3:4] == ["add"] and ag.isolate_soft(c)), 116)
        self.assertIsNone(self.agent.state.get("isolation"))
        self.assertNotIn("isolation_pending", self.agent.status_info())

    def test_isolating_again_cancels_the_previous_thread(self):
        self.f.delay = 0.01
        self.assertTrue(self.agent.isolate(10)[0])
        first = self.agent._iso_thread
        self.f.delay = 0.0
        self.assertTrue(self.agent.isolate(10)[0])
        first.join(10)
        self.assertFalse(first.is_alive())
        self.wait_soft()
        self.assertEqual(len(self.f.rules), 24 - 4 + 116)      # 한 벌만 남는다 (겹쳐 들어가지 않는다)
        self.assertEqual(len({tuple(a) for a in self.f.rules}), len(self.f.rules))

    def test_soft_time_limit(self):
        with mock.patch.object(ag, "ISOLATE_SOFT_SECONDS", 0.0), self.assertLogs(LOG, "WARNING") as lg:
            self.assertTrue(self.agent.isolate(10)[0])
            self.wait_soft()
        self.assertEqual(self.agent._iso_soft, {"pending": 0, "failed": 116})
        self.assertTrue(any("시간 한도" in m for m in lg.output))
        self.assertFalse(any(ag.isolate_soft(a) for a in self.f.rules))


class TestTimeBound(AgentBase):
    def test_run_all_stops_at_deadline(self):
        calls = []
        with patched(lambda argv: calls.append(argv) or proc()):
            ok, msg = ag.Agent._run_all([["a", "1"], ["a", "2"]], deadline=time.monotonic() - 1)
            self.assertFalse(ok)
            self.assertIn("시간 한도", msg)
            self.assertEqual(calls, [])
            self.assertEqual(ag.Agent._run_all([["a", "1"]], deadline=time.monotonic() + 5), (True, ""))
        self.assertIsNone(getattr(ag._run_limit, "seconds", None))

    def test_slow_hard_rules_fail_and_roll_back(self):
        self.agent.fw.name = "nft"
        calls = []
        with patched(lambda argv: calls.append(list(argv)) or proc()), \
                mock.patch.object(ag, "ISOLATE_HARD_SECONDS", -1.0):
            ok, msg = self.agent.isolate(10)
        self.assertFalse(ok)
        self.assertIn("시간 한도", msg)
        self.assertEqual(calls, [["nft", "delete", "table", "inet", "sels_isolate"]] * 2)  # 정리, 되돌림
        self.assertIsNone(self.agent.state.get("isolation"))

    def test_per_command_timeout_shrinks_to_what_is_left(self):
        seen = []

        def fake(argv, **kw):
            seen.append(kw["timeout"])
            self.assertIs(kw["shell"], False)
            return proc()
        with mock.patch.object(ag.subprocess, "run", side_effect=fake):
            ag._run_argv(["x"])
            ag.Agent._run_all([["x"]], deadline=time.monotonic() + 4)
            ag._run_argv(["x"])
        self.assertEqual(seen[0], 30)
        self.assertLessEqual(seen[1], 4)
        self.assertEqual(seen[2], 30)                          # 한도는 그 작업이 끝나면 풀린다


# ====================================================================== 3번: 링크 안 주소의 격리 예외
class TestLinkLocalAllow(unittest.TestCase):
    def test_allowed_link_local_address_is_in_no_rule(self):
        for extra, inside, outside in ((("fe80::1/128",), ("fe80::1",), ("fe80::2", "fe80::")),
                                       (("fe80::/64",), ("fe80::1", "fe80::ffff:1"), ("fe80:0:0:1::1", "febf::1")),
                                       (("ff02::1:2/128",), ("ff02::1:2",), ("ff02::1", "ff02::fb")),
                                       (("255.255.255.255/32",), ("255.255.255.255",), ())):
            r = win_rules(extra=extra)
            for ip in inside:
                self.assertEqual([a for a in r if covers(a, ip)], [], (extra, ip))
            for ip in outside:                                 # 나머지 이웃은 그대로 막힌다
                hit = [a for a in r if covers(a, ip)]
                self.assertTrue(any("protocol=tcp" in a for a in hit), (extra, ip))
                self.assertTrue(any("protocol=47" in a for a in hit), (extra, ip))

    def test_before_fix_shape_is_gone(self):
        r = win_rules(extra=("fe80::1/128",))
        self.assertFalse(any("fe80::/10" in remote_tokens(a) for a in r))
        self.assertTrue(any("fe80::2-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff" in remote_tokens(a) for a in r))

    def test_scoped_address_inside_an_allowed_range_gets_no_rule(self):
        # 저장된 상태를 다시 읽을 때처럼 '모든 포트를 여는 대역' 안에 포트 제한 주소가 함께 들어온 경우
        allowed = [net("127.0.0.0/8"), net("::1/128"), net("192.0.2.0/24")]
        scoped = [(net("192.0.2.10/32"), "tcp", 8787, "remote")]
        r = ag.build_isolate_argv("windows", allowed, scoped)
        self.assertEqual([a for a in r if covers(a, "192.0.2.10")], [])


# ====================================================================== 4번: 리눅스 격리
class TestLinuxIsolationV6(unittest.TestCase):
    def plan(self):
        return ag.isolation_plan([SOC4, SOC6], 8787, [], [DNS4])

    def test_nft_dhcpv6_and_icmpv6_errors(self):
        flat = [" ".join(a) for a in ag.build_isolate_argv("nft", *self.plan())]
        t = "nft add rule inet sels_isolate "
        want = (t + "in ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
                t + "out ip6 saddr fe80::/10 udp sport 546 udp dport 547 accept",
                t + "in icmpv6 type { 1, 2, 3, 4 } accept")
        for w in want:
            self.assertIn(w, flat)
            self.assertLess(flat.index(w), flat.index(t + "in drop"))
        self.assertFalse(any(" out " in x and "icmpv6 type { 1, 2, 3, 4 }" in x for x in flat))   # 나가는 쪽은 열지 않는다
        # 이미 맺어진 연결을 통째로 허용하는 규칙은 두지 않는다 (격리 전의 연결이 이어지므로)
        self.assertFalse(any("established" in x or "related" in x or " ct " in x for x in flat))
        self.assertEqual(flat[-3:], [t + "in drop", t + "out drop", t + "fwd drop"])

    def test_iptables_dhcpv6_and_icmpv6_errors(self):
        argvs = ag.build_isolate_argv("iptables", *self.plan())
        six = [a[2:] for a in argvs if a[0] == "ip6tables"]
        IN, OUT = "SELS_ISO_IN", "SELS_ISO_OUT"
        want = [["-A", IN, "-s", "fe80::/10", "-p", "udp", "--sport", "547", "--dport", "546", "-j", "ACCEPT"],
                ["-A", OUT, "-s", "fe80::/10", "-p", "udp", "--sport", "546", "--dport", "547", "-j", "ACCEPT"]]
        want += [["-A", IN, "-p", "ipv6-icmp", "--icmpv6-type", str(n), "-j", "ACCEPT"] for n in (1, 2, 3, 4)]
        for w in want:
            self.assertIn(w, six)
            self.assertLess(six.index(w), six.index(["-A", IN, "-j", "DROP"]))
            self.assertLess(six.index(w), six.index(["-A", OUT, "-j", "DROP"]))
        self.assertFalse(any(a[1] == OUT and "--icmpv6-type" in a and a[a.index("--icmpv6-type") + 1] in "1234"
                             for a in six))
        four = [a for a in argvs if a[0] == "iptables"]
        self.assertFalse(any("546" in a or "ipv6-icmp" in a for a in four))
        self.assertFalse(any("conntrack" in a or "state" in a or "--ctstate" in a for a in argvs))


# ====================================================================== 가짜 nft / iptables (격리용)
class NftIso:
    NOENT = b"Error: No such file or directory"

    def __init__(self):
        self.tables, self.calls = {}, []

    def flush_ruleset(self):
        self.tables.clear()

    def __call__(self, argv):
        self.calls.append(list(argv))
        a = argv
        if a[1:3] == ["add", "table"]:
            self.tables.setdefault(a[4], {})
            return proc()
        if a[1:3] == ["delete", "table"]:
            return proc() if self.tables.pop(a[4], None) is not None else proc(1, err=self.NOENT)
        t = self.tables.get(a[4])
        if t is None:
            return proc(1, err=self.NOENT)
        if a[1:3] == ["add", "chain"]:
            t.setdefault(a[5], {"hook": a[a.index("hook") + 1], "rules": []})
        elif a[1:3] == ["add", "rule"]:
            t[a[5]]["rules"].append(" ".join(a[6:]))
        elif a[1:3] == ["list", "table"]:
            out = ["table inet %s {" % a[4]]
            for name, ch in t.items():
                out += ["\tchain %s {" % name, "\t\ttype filter hook %s priority filter - 10; policy accept;" % ch["hook"]]
                out += ["\t\t" + r for r in ch["rules"]] + ["\t}"]
            return proc(out=("\n".join(out) + "\n}\n").encode())
        else:
            return proc(1, err=b"?")
        return proc()


class Ipt:
    """iptables/ip6tables 흉내 (에이전트·서버 양쪽 실행기 모양을 모두 받는다)."""

    def __init__(self, docker=("iptables",)):
        self.calls = []
        self.chains = {b: {"INPUT": [], "FORWARD": [], "OUTPUT": []} for b in ("iptables", "ip6tables")}
        for b in docker:
            self.chains[b]["DOCKER-USER"] = [["-j", "RETURN"]]

    def wipe(self, tool="iptables", prefix="SELS"):
        """firewalld reload 나 iptables -F/-X 처럼: 전용 체인과 그 점프가 모두 사라진다."""
        ch = self.chains[tool]
        for name in [k for k in ch if k.startswith(prefix)]:
            del ch[name]
        for name in ch:
            ch[name] = [r for r in ch[name] if not (r[:1] == ["-j"] and r[1].startswith(prefix))]

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        tool, rest = argv[0], argv[2:]
        assert argv[1] == "-w", argv
        ch, op = self.chains[tool], rest[0]
        missing = proc(1, err=b"iptables: No chain/target/match by that name.")
        if op == "-n":
            return proc() if rest[2] in ch else missing
        if op == "-N":
            if rest[1] in ch:
                return proc(1, err=b"Chain already exists.")
            ch[rest[1]] = []
            return proc()
        if rest[1] not in ch:
            return missing
        if op == "-F":
            ch[rest[1]] = []
            return proc()
        if op == "-X":
            del ch[rest[1]]
            return proc()
        spec = rest[2:]
        if op == "-I" and spec and spec[0].isdigit():
            spec = spec[1:]
        if spec[:1] == ["-j"] and spec[1].startswith("SELS") and spec[1] not in ch and op in ("-I", "-A"):
            return missing
        if op == "-C":
            return proc(0 if spec in ch[rest[1]] else 1, err=b"iptables: Bad rule (does a matching rule exist?)")
        if op == "-I":
            ch[rest[1]].insert(0, spec)
        elif op == "-A":
            ch[rest[1]].append(spec)
        elif op == "-D":
            if spec not in ch[rest[1]]:
                return proc(1, err=b"iptables: Bad rule (does a matching rule exist?)")
            ch[rest[1]].remove(spec)
        return proc()


def spec(ip, flag="-s"):
    return [flag, ip, "-m", "comment", "--comment", "sels", "-j", "DROP"]


# ====================================================================== 5번: 격리 주기 점검
class TestIsolationVerifyNft(AgentBase):
    def setUp(self):
        super().setUp()
        self.agent.fw.name = "nft"
        self.f = NftIso()
        p = patched(self.f)
        p.start()
        self.addCleanup(p.stop)
        self.assertTrue(self.agent.isolate(30)[0])
        self.before = json.dumps(self.f.tables, sort_keys=True)

    def test_intact_isolation_is_left_alone(self):
        n = len(self.f.calls)
        self.assertIs(self.agent.verify_isolation(), True)
        self.assertEqual(self.f.calls[n:], [["nft", "list", "table", "inet", "sels_isolate"]])   # 조회 한 번뿐
        self.assertEqual(self.agent.status_info()["isolation_reapplied"], 0)

    def test_flush_ruleset_is_detected_and_isolation_reapplied(self):
        self.f.flush_ruleset()
        with self.assertLogs(LOG, "WARNING") as lg:
            self.assertIs(self.agent.verify_isolation(), False)
        self.assertEqual(json.dumps(self.f.tables, sort_keys=True), self.before)
        self.assertTrue(any("사라졌습니다" in m for m in lg.output) and any("다시 걸었습니다" in m for m in lg.output))
        info = self.agent.status_info()                        # 서버에 올리는 상태 보고에 남는다
        self.assertEqual(info["isolation_reapplied"], 1)
        self.assertAlmostEqual(info["isolation_reapplied_at"], time.time(), delta=5)
        self.assertEqual(info["isolation_problem"], "")
        self.assertIs(self.agent.verify_isolation(), True)

    def test_flushed_chain_without_drop_is_detected(self):
        self.f.tables["sels_isolate"]["out"]["rules"].clear()                # nft flush chain … 처럼 규칙만 사라짐
        with self.assertLogs(LOG, "WARNING"):
            self.assertIs(self.agent.verify_isolation(), False)
        self.assertEqual(json.dumps(self.f.tables, sort_keys=True), self.before)

    def test_main_loop_checks_without_any_block(self):
        self.assertEqual(self.agent.state.get("blocks"), {})
        self.f.flush_ruleset()
        self.agent.expire_blocks()                             # 점검 시각 전: 그대로
        self.assertEqual(self.f.tables, {})
        self.agent._next_iso_verify = 0
        with self.assertLogs(LOG, "WARNING"):
            self.agent.expire_blocks()
        self.assertEqual(json.dumps(self.f.tables, sort_keys=True), self.before)
        self.assertGreater(self.agent._next_iso_verify, time.monotonic() + 30)

    def test_failed_reapply_is_reported_and_retried(self):
        self.f.flush_ruleset()
        inner = self.f

        def deny(argv):
            if argv[1:3] == ["add", "table"]:
                return proc(1, err=b"Operation not permitted")
            return inner(argv)
        with patched(deny), self.assertLogs(LOG, "WARNING") as lg:
            self.assertIs(self.agent.verify_isolation(), False)
        self.assertTrue(any("격리되어 있지 않습니다" in m for m in lg.output))
        self.assertIn("다시 걸지 못함", self.agent.status_info()["isolation_problem"])
        self.assertIsNotNone(self.agent.state.get("isolation"))                  # 상태는 그대로: 다음 점검 때 다시 시도
        with self.assertLogs(LOG, "WARNING"):
            self.assertIs(self.agent.verify_isolation(), False)
        self.assertEqual(self.agent.status_info()["isolation_problem"], "")
        self.assertEqual(json.dumps(self.f.tables, sort_keys=True), self.before)

    def test_nothing_to_do_when_not_isolated_or_dryrun(self):
        self.agent.unisolate()
        n = len(self.f.calls)
        self.assertIsNone(self.agent.verify_isolation())
        self.assertEqual(len(self.f.calls), n)

    def test_intact_parser(self):
        good = ("table inet sels_isolate {\n\tchain in {\n\t\ttype filter hook input priority filter - 10; policy "
                "accept;\n\t\tiif \"lo\" accept\n\t\tdrop\n\t}\n\tchain out {\n\t\ttype filter hook output priority "
                "-10; policy accept;\n\t\tdrop\n\t}\n\tchain fwd {\n\t\ttype filter hook forward priority -10; policy "
                "accept;\n\t\tdrop\n\t}\n}\n")
        self.assertTrue(ag.nft_isolation_intact(good))
        self.assertFalse(ag.nft_isolation_intact(good.replace("\t\tdrop\n\t}\n\tchain fwd", "\t}\n\tchain fwd")))
        self.assertFalse(ag.nft_isolation_intact(good.replace("hook forward", "hook prerouting")))
        self.assertFalse(ag.nft_isolation_intact(""))


class TestIsolationVerifyIptables(AgentBase):
    def setUp(self):
        super().setUp()
        self.agent.fw.name = "iptables"
        self.f = Ipt()
        for p in (patched(self.f), mock.patch.object(ag, "ipv6_in_use", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.assertTrue(self.agent.isolate(30)[0])
        self.before = json.dumps(self.f.chains, sort_keys=True)

    def check_restored(self):
        with self.assertLogs(LOG, "WARNING"):
            self.assertIs(self.agent.verify_isolation(), False)
        self.assertEqual(json.dumps(self.f.chains, sort_keys=True), self.before)
        self.assertIs(self.agent.verify_isolation(), True)

    def test_intact_uses_only_read_only_checks(self):
        n = len(self.f.calls)
        self.assertIs(self.agent.verify_isolation(), True)
        self.assertTrue(all(c[2] in ("-C", "-n") for c in self.f.calls[n:]), self.f.calls[n:])
        self.assertEqual(json.dumps(self.f.chains, sort_keys=True), self.before)

    def test_removed_chains_are_rebuilt(self):
        self.f.wipe("iptables")
        self.check_restored()

    def test_only_the_input_jump_removed(self):
        self.f.chains["ip6tables"]["INPUT"].clear()
        self.check_restored()

    def test_only_the_forward_jump_removed(self):
        self.f.chains["iptables"]["DOCKER-USER"].remove(["-j", "SELS_ISO_FWD"])
        self.check_restored()

    def test_final_drop_removed(self):
        self.f.chains["iptables"]["SELS_ISO_OUT"].remove(["-j", "DROP"])
        self.check_restored()

    def test_check_commands_are_read_only(self):
        for backend in ("windows", "nft", "iptables"):
            for a in ag.isolate_check_argv(backend, {"iptables": "DOCKER-USER"}):
                flat = " ".join(a)
                self.assertTrue(" show rule " in flat or " list table " in flat or " -C " in flat, flat)
        with self.assertRaises(ValueError):
            ag.isolate_check_argv("iptables", {"iptables": "INPUT; reboot"})
        self.assertEqual(len(ag.isolate_check_argv("iptables", None, v6=False)), 6)


class TestIsolationVerifyWindows(AgentBase):
    def setUp(self):
        super().setUp()
        self.agent.fw.name = "windows"
        self.f = Netsh()
        for p in (patched(self.f), mock.patch.object(ag, "dhcp_servers", return_value=[DHCP])):
            p.start()
            self.addCleanup(p.stop)
        self.assertTrue(self.agent.isolate(30)[0])
        self.wait_soft()
        self.total = len(self.f.rules)

    def test_intact_runs_two_show_commands_only(self):
        n = len(self.f.calls)
        self.assertIs(self.agent.verify_isolation(), True)
        self.assertEqual([c[3:] for c in self.f.calls[n:]],
                         [["show", "rule", "name=SelS_Isolate_In"], ["show", "rule", "name=SelS_Isolate_Out"]])

    def test_deleted_rules_are_reapplied(self):
        self.f.rules = [a for a in self.f.rules if a[5] != "name=SelS_Isolate_Out"]     # 누가 한쪽 이름을 지움
        with self.assertLogs(LOG, "WARNING"):
            self.assertIs(self.agent.verify_isolation(), False)
            self.wait_soft()
        self.assertEqual(len(self.f.rules), self.total)
        self.assertEqual(self.agent.status_info()["isolation_reapplied"], 1)

    def test_partly_deleted_rules_are_noticed_by_count(self):
        self.f.rules = self.f.rules[:2] + [a for a in self.f.rules[2:] if ag.isolate_soft(a)][:1]
        with self.assertLogs(LOG, "WARNING") as lg:
            self.assertIs(self.agent.verify_isolation(), False)
            self.wait_soft()
        self.assertTrue(any("개뿐" in m for m in lg.output))
        self.assertEqual(len(self.f.rules), self.total)

    def test_missing_soft_rules_alone_do_not_trigger_a_rebuild(self):
        self.f.rules = [a for a in self.f.rules if not ag.isolate_soft(a)]
        self.assertIs(self.agent.verify_isolation(), True)


# ====================================================================== 6번: iptables 점검, 서버 unblock
class TestAgentIptablesVerify(unittest.TestCase):
    def setUp(self):
        self.f = Ipt()
        self.fw = ag.Firewall("iptables")
        p = patched(self.f)
        p.start()
        self.addCleanup(p.stop)
        self.assertTrue(self.fw.apply(V4, True, True)[0])
        self.assertTrue(self.fw.apply(V6, True)[0])
        self.before = snapshot(self.f.chains)

    def lose(self, tool, chain, rule):
        self.f.chains[tool][chain].remove(rule)
        with self.assertLogs(LOG, "WARNING"):
            self.fw.verify()
        self.assertEqual(snapshot(self.f.chains), self.before)

    def test_docker_user_rule_lost(self):
        self.lose("iptables", "DOCKER-USER", spec(V4))

    def test_docker_user_outbound_rule_lost(self):
        self.lose("iptables", "DOCKER-USER", spec(V4, "-d"))

    def test_forward_rule_lost(self):
        self.lose("ip6tables", "FORWARD", spec(V6))

    def test_output_rule_lost(self):
        self.lose("iptables", "OUTPUT", spec(V4, "-d"))

    def test_input_rule_lost(self):
        self.lose("iptables", "INPUT", spec(V4))

    def test_nothing_lost_changes_nothing(self):
        n = len(self.f.calls)
        with no_warnings(self):
            self.fw.verify()
        self.assertTrue(all(c[2] in ("-C", "-n") for c in self.f.calls[n:]))
        self.assertEqual(snapshot(self.f.chains), self.before)


class TestServerIptablesUnblock(unittest.TestCase):
    def backend(self, **opts):
        self.f = Ipt()
        return srv.IptablesBackend(self.f, lambda n: "/sbin/" + n, **opts)

    def test_unblock_after_chains_removed_succeeds_and_rebuilds_the_rest(self):
        b = self.backend(block_outbound=True)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block("203.0.113.10")[0])
        self.f.wipe("iptables")
        ok, msg = b.unblock(V4)
        self.assertTrue(ok, msg)
        c = self.f.chains["iptables"]
        other = "203.0.113.10"
        self.assertEqual(c["SELS"], [spec(other)])                           # 남은 차단은 다시 걸렸다
        self.assertEqual(c["SELS_OUT"], [spec(other, "-d")])
        self.assertEqual(sorted(map(tuple, c["SELS_FWD"])), sorted(map(tuple, [spec(other), spec(other, "-d")])))
        self.assertEqual(c["INPUT"], [["-j", "SELS"]])
        self.assertEqual(c["OUTPUT"], [["-j", "SELS_OUT"]])
        self.assertIn(["-j", "SELS_FWD"], c["DOCKER-USER"])
        self.assertNotIn(V4, json.dumps(c))                                      # 푼 주소는 다시 걸리지 않는다
        self.assertEqual(sorted(b._want), [other])

    def test_on_reset_readding_the_address_does_not_leave_it_blocked(self):
        calls = []
        b = self.backend()
        b.on_reset = lambda: calls.append(1) or b.restore([V4, "203.0.113.10"])  # 호출 쪽 목록에는 아직 남아 있다
        b.block(V4)
        b.block("203.0.113.10")
        self.f.wipe("iptables")
        ok, _ = b.unblock(V4)
        self.assertTrue(ok)
        self.assertEqual(calls, [1])
        self.assertEqual(self.f.chains["iptables"]["SELS"], [spec("203.0.113.10")])
        self.assertNotIn(V4, b._want)

    def test_last_unblock_after_chains_removed(self):
        b = self.backend()
        b.block(V4)
        self.f.wipe("iptables")
        ok, msg = b.unblock(V4)
        self.assertTrue(ok, msg)
        self.assertEqual(self.f.chains["iptables"]["SELS"], [])

    def test_unblock_in_a_fresh_process_does_not_create_chains(self):
        b = self.backend()
        ok, msg = b.unblock(V4)
        self.assertTrue(ok)
        self.assertIn("이미 없습니다", msg)
        self.assertNotIn("SELS", self.f.chains["iptables"])
        self.assertFalse(any(c[2] in ("-N", "-I") for c in self.f.calls))

    def test_chain_vanishing_between_check_and_delete_counts_as_gone(self):
        b = self.backend()
        b.block(V4)
        inner = self.f

        def racing(argv, **kw):
            if argv[2] == "-D":
                return proc(1, err=b"iptables: No chain/target/match by that name.")
            return inner(argv, **kw)
        b.runner = racing
        ok, msg = b.unblock(V4)
        self.assertTrue(ok, msg)

    def test_other_delete_errors_still_fail(self):
        b = self.backend()
        b.block(V4)
        inner = self.f
        b.runner = lambda argv, **kw: proc(4, err=b"Permission denied") if argv[2] == "-D" else inner(argv, **kw)
        self.assertFalse(b.unblock(V4)[0])

    def test_verify_and_on_reset_interface(self):
        b = self.backend()
        hits = []
        b.on_reset = lambda: hits.append(1)
        b.block(V4)
        self.assertIs(b.verify(), True)
        self.assertEqual(hits, [])
        self.f.wipe("iptables")
        self.assertIs(b.verify(), True)
        self.assertEqual(hits, [1])
        self.assertEqual(self.f.chains["iptables"]["SELS"], [spec(V4)])


# ====================================================================== 7번: _ips_in
class TestIpsIn(unittest.TestCase):
    def test_ipv6_prefix_is_not_read_as_a_host(self):
        self.assertEqual(srv._ips_in("2001:db8::/32"), set())                    # 예전: {'2001:db8::'} (주소 하나로 읽힘)
        self.assertEqual(srv._ips_in("-s 2001:db8::/32 -j DROP"), set())
        self.assertEqual(srv._ips_in("2001:db8:1:2::/64"), {"2001:db8:1:2::/64"})
        self.assertEqual(srv._ips_in("2001:db8:1:2:3::/80"), {"2001:db8:1:2:3::/80"})
        self.assertEqual(srv._ips_in("2001:db8::7/128"), {"2001:db8::7"})

    def test_ipv4_forms_are_unchanged(self):
        self.assertEqual(srv._ips_in("203.0.113.9/32"), {"203.0.113.9"})
        self.assertEqual(srv._ips_in("203.0.113.9"), {"203.0.113.9"})
        self.assertEqual(srv._ips_in("203.0.113.0/24"), set())
        self.assertEqual(srv._ips_in("DENY 203.0.113.9, 2001:db8:1:2::5."), {"203.0.113.9", "2001:db8:1:2::5"})
        self.assertEqual(srv._ips_in("::2 2001:db8:1:2::"), {"::2", "2001:db8:1:2::"})

    def test_list_blocked_ignores_a_wide_foreign_rule(self):
        f = Ipt()
        b = srv.IptablesBackend(f, lambda n: "/sbin/" + n)
        b.block(V4)

        def runner(argv, **kw):
            if argv[2] == "-S":
                if argv[0] == "ip6tables":
                    return proc(out=b"-N SELS\n-A SELS -s 2001:db8::/32 -j DROP\n"
                                    b"-A SELS -s 2001:db8:1:2::/64 -m comment --comment sels -j DROP\n")
                return proc(out=b"-N SELS\n-A SELS -s 203.0.113.9/32 -m comment --comment sels -j DROP\n")
            return f(argv, **kw)
        b.runner = runner
        self.assertEqual(b.list_blocked(), {V4, "2001:db8:1:2::/64"})


# ====================================================================== 8번: journald
class Lines:
    def __init__(self, lines, boom=None):
        self.lines, self.boom, self.closed = list(lines), boom, False

    def __iter__(self):
        for ln in self.lines:
            yield ln
        if self.boom:
            raise self.boom

    def read(self):
        return b""

    def close(self):
        self.closed = True


class FakeJournalctl:
    def __init__(self, lines, boom=None, exits=True, stubborn=False):
        self.stdout, self.stderr = Lines(lines, boom), io.BytesIO(b"")
        self.returncode = 0 if exits and not boom else None
        self.stubborn, self.log = stubborn, []

    def poll(self):
        return self.returncode

    def terminate(self):
        self.log.append("terminate")
        if not self.stubborn:
            self.returncode = -15

    def kill(self):
        self.log.append("kill")
        self.returncode = -9

    def wait(self, timeout=None):
        self.log.append("wait")
        if self.returncode is None:
            raise ag.subprocess.TimeoutExpired("journalctl", timeout)
        return self.returncode


class TestJournald(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sink = ag.Sink()
        self.src = ag.JournaldSource(self.sink, ag.State(os.path.join(self.tmp, "s.json")), ["sshd"])

    def drain(self):
        out = []
        while not self.sink.q.empty():
            out.append(self.sink.q.get_nowait())
        return out

    def test_absurd_timestamps_fall_back_to_now(self):
        year = time.strftime("%Y")
        for ts in ("9" * 30, "9" * 400, str(10 ** 19), "-5", "abc", None, 1e400, [], "253402300800000000"):
            d = {"MESSAGE": "Failed password for root", "__REALTIME_TIMESTAMP": ts, "_HOSTNAME": "h"}
            r = ag.journal_to_line(d)
            self.assertIsNotNone(r, ts)
            self.assertTrue(r[1].startswith(year), (ts, r[1]))
        ok = ag.journal_to_line({"MESSAGE": "x", "__REALTIME_TIMESTAMP": "1700000000000000", "_HOSTNAME": "h"})
        self.assertTrue(ok[1].startswith("2023-11-1"))

    def test_bad_record_still_moves_the_cursor(self):
        bad = json.dumps({"MESSAGE": "Failed password", "__REALTIME_TIMESTAMP": "9" * 30, "__CURSOR": "c1"}).encode()
        self.src.handle_line(bad)
        self.assertEqual(self.src.cursor, "c1")
        (ev, cp), = self.drain()
        self.assertEqual(cp, ("journald:journald", "c1"))
        self.assertEqual(ev["kind"], "auth")
        # 줄로 바꾸는 데서 어떤 오류가 나도 커서는 넘어간다 (같은 기록에서 끝없이 다시 시작하지 않는다)
        with mock.patch.object(ag, "journal_to_line", side_effect=OSError(22, "Invalid argument")), \
                self.assertLogs(LOG, "WARNING"):
            self.src.handle_line(json.dumps({"MESSAGE": "x", "__CURSOR": "c2"}).encode())
        self.assertEqual(self.src.cursor, "c2")
        self.assertEqual(self.drain(), [(None, ("journald:journald", "c2"))])
        self.assertIn("c2", self.src.argv())
        for junk in (b"not json", b"[1, 2]", b'"text"'):
            self.src.handle_line(junk)
        self.assertEqual(self.src.cursor, "c2")

    def test_old_process_is_terminated_and_reaped_on_error(self):
        line = json.dumps({"MESSAGE": "ok", "__CURSOR": "c9"}).encode()
        p = FakeJournalctl([line], boom=RuntimeError("pipe"))
        with self.assertLogs(LOG, "WARNING"):
            self.src.run_once(popen=lambda *a, **k: p)
        self.assertEqual(p.log, ["terminate", "wait"])
        self.assertTrue(p.stdout.closed)
        self.assertEqual(self.src.cursor, "c9")

    def test_stubborn_process_is_killed(self):
        p = FakeJournalctl([], boom=RuntimeError("x"), stubborn=True)
        with self.assertLogs(LOG, "WARNING"):
            self.src.run_once(popen=lambda *a, **k: p)
        self.assertEqual(p.log, ["terminate", "wait", "kill", "wait"])

    def test_normal_exit_is_only_reaped(self):
        p = FakeJournalctl([])
        seen = {}

        def popen(argv, **kw):
            seen["argv"], seen["kw"] = argv, kw
            return p
        with self.assertLogs(LOG, "WARNING"):
            self.src.run_once(popen=popen)
        self.assertEqual(p.log, ["wait"])                      # 스스로 끝난 프로세스는 거두기만 한다
        self.assertEqual(seen["argv"][:2], ["journalctl", "-f"])
        self.assertIs(seen["kw"]["shell"], False)


# ====================================================================== 9번: Windows 이벤트 수집
PS = "Microsoft-Windows-PowerShell/Operational"


class TestWinEventSource(unittest.TestCase):
    def setUp(self):
        self.sink = ag.Sink()
        self.src = ag.WinEventSource(self.sink, SimpleNamespace(get=lambda k, d=None: {}),
                                     {"Security": [4624], PS: [4104], "Microsoft-Windows-Sysmon/Operational": [1]})
        self.sent = []

    def run_ps(self, out=b"[]", rc=0, err=b"", now=None):
        def fake(argv, **kw):
            self.sent.append((argv, kw))
            return proc(rc, out, err)
        with mock.patch.object(ag.subprocess, "run", side_effect=fake):
            return self.src.poll(now)

    def drain(self):
        out = []
        while not self.sink.q.empty():
            out.append(self.sink.q.get_nowait())
        return out

    def block(self, text, path="", rid=10):
        return {"Channel": PS, "Id": 4104, "RecordId": rid, "Data": {"ScriptBlockText": text, "Path": path}}

    def test_own_script_block_is_dropped_only_when_it_is_really_ours(self):
        self.src.bookmark[PS] = 5
        self.run_ps()
        own = self.sent[0][1]["input"].decode("ascii")
        piece = "\n".join(own.split("\n")[3:9])                # 보낸 스크립트의 한 부분 (줄바꿈·공백은 달라도 된다)
        self.assertTrue(self.src.is_own_script(self.block(piece)))
        self.assertTrue(self.src.is_own_script(self.block("  " + own.replace("\n", "\r\n"))))
        self.assertFalse(self.src.is_own_script(self.block(piece, path="C:\\Temp\\x.ps1")))     # 파일에서 실행된 것
        self.assertFalse(self.src.is_own_script(self.block(piece + " ; Invoke-Mimikatz")))      # 덧붙인 것
        self.assertFalse(self.src.is_own_script(self.block("Get-WinEvent -LogName Security")))  # 비슷하기만 한 것
        self.assertFalse(self.src.is_own_script(self.block("")))
        self.assertFalse(self.src.is_own_script({"Channel": "Security", "Id": 4104, "Data": {"ScriptBlockText": piece}}))
        self.assertFalse(self.src.is_own_script({"Channel": PS, "Id": 4103, "Data": {"ScriptBlockText": piece}}))
        n = self.src.handle([self.block(piece, rid=11), self.block("IEX (New-Object Net.WebClient)", rid=12)])
        self.assertEqual(n, {PS: 2})
        got = self.drain()
        self.assertEqual([e and e["record"]["RecordId"] for e, _ in got], [None, 12])           # 자기 것은 위치만 옮긴다
        self.assertEqual([cp for _, cp in got], [("winevent:" + PS, 11), ("winevent:" + PS, 12)])
        self.assertEqual(self.src.dropped_own, 1)

    def test_only_recent_scripts_are_remembered(self):
        for i in range(12):
            self.src.bookmark["Security"] = i
            self.run_ps()
        self.assertEqual(len(self.src._own), ag.WIN_OWN_SCRIPTS)
        old = self.sent[0][1]["input"].decode("ascii")
        self.assertFalse(self.src.is_own_script(self.block(old)))

    def test_no_console_window_on_windows(self):
        with mock.patch.object(ag.os, "name", "nt"):
            self.run_ps()
        argv, kw = self.sent[0]
        self.assertEqual(kw["creationflags"], 0x08000000)      # CREATE_NO_WINDOW
        self.assertEqual(argv, ["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"])
        self.assertIs(kw["shell"], False)

    def test_process_errors_are_logged_but_rate_limited(self):
        with self.assertLogs(LOG, "WARNING") as lg:
            self.assertEqual(self.run_ps(out=b"", rc=1, err=b"Access is denied\r\n", now=1000.0), [])
        self.assertIn("Access is denied", lg.output[0])
        self.assertIn("코드 1", lg.output[0])
        with no_warnings(self):
            self.run_ps(out=b"", rc=1, err=b"Access is denied\r\n", now=1010.0)                 # 같은 내용은 다시 알리지 않는다
        with self.assertLogs(LOG, "WARNING"):
            self.run_ps(out=b"", rc=1, err=b"Access is denied\r\n", now=1000.0 + 3600)          # 1시간 뒤에는 다시
        with self.assertLogs(LOG, "WARNING"):
            self.run_ps(out=b"[]", rc=0, err=b"other problem", now=5000.0)                      # 내용이 바뀌면 바로
        with no_warnings(self):
            self.run_ps(now=5001.0)
        self.assertEqual(self.src._proc_fail[0], 0)

    def test_channel_error_is_reported_and_retried_slowly(self):
        sysmon = "Microsoft-Windows-Sysmon/Operational"
        recs = [{"Channel": sysmon, "Error": "ChannelNotFound no such log"}, {"Channel": "Security", "Bookmark": 7}]
        with self.assertLogs(LOG, "WARNING") as lg:
            self.src.handle(recs, now=1000.0)
        self.assertIn(sysmon, lg.output[0])
        self.assertIn("ChannelNotFound", lg.output[0])
        self.assertEqual(self.src.bookmark["Security"], 7)
        self.run_ps(now=1030.0)                                # 아직 다시 물어볼 때가 아니다: 스크립트에서 빠진다
        data = self.sent[-1][1]["input"]
        self.assertNotIn(b"Sysmon", data)
        self.assertIn(b'"name": "Security"', data)
        self.run_ps(now=1061.0)                                # 1분 뒤 다시 물어본다
        self.assertIn(b"Sysmon", self.sent[-1][1]["input"])
        with no_warnings(self):                # 또 실패: 기다리는 시간은 두 배, 알림은 1시간에 한 번
            self.src.handle([{"Channel": sysmon, "Error": "ChannelNotFound"}], now=1061.0)
        self.assertEqual(self.src._failed[sysmon][1], 1061.0 + 120)
        for _ in range(12):
            self.src._note_channel_failure(sysmon, "x", 1061.0)
        self.assertEqual(self.src._failed[sysmon][1], 1061.0 + 3600)                            # 최대 1시간
        with self.assertLogs(LOG, "INFO") as lg:
            self.src.handle([{"Channel": sysmon, "Bookmark": 3}], now=9000.0)                   # 다시 읽히면 정상으로
        self.assertNotIn(sysmon, self.src._failed)
        self.assertTrue(any("다시 읽기 시작" in m for m in lg.output))

    def test_nothing_runs_when_every_channel_is_waiting(self):
        for ch in self.src.channels:
            self.src._failed[ch] = [1, 500.0, 100.0]             # 500초까지는 다시 묻지 않는다
        self.assertEqual(self.run_ps(now=200.0), [])
        self.assertEqual(self.sent, [])

    def test_script_reports_channel_errors_instead_of_skipping_silently(self):
        script = ag.build_ps_script(ag.DEFAULT_WIN_CHANNELS, {})
        self.assertNotIn("if (-not $top) { continue }", script)
        self.assertIn("-ErrorVariable err", script)
        self.assertIn("Error=((", script)
        self.assertIn("NoMatchingEventsFound", script)         # 빈 로그(지워진 로그)는 오류가 아니다: 책갈피를 0 으로
        data = ag.ps_stdin_bytes(script).decode("ascii")       # ASCII 가 아니면 여기서 실패
        self.assertTrue(data.endswith("\n\n"))
        self.assertTrue(all(ln.strip() and not ln.lstrip().startswith("#") for ln in data[:-2].split("\n")))
        self.assertEqual(data.count("{"), data.count("}"))


if __name__ == "__main__":
    unittest.main()
