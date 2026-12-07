"""점검 지적 수정 확인 (에이전트): 나가는 연결 차단, 격리 중 DNS·SOC 서버 포트 제한과 IPv6 이웃 탐색,
서명 없는 시각 응답으로 차단·격리가 일찍 풀리지 않는지, Windows 이벤트 조회 실행 방식.

외부 명령(netsh/nft/iptables/powershell)은 실행하지 않는다: 명령 목록만 만들거나 가짜 실행기를 주입한다.
python -m unittest tests/test_audit_resp_agent.py
"""
import importlib.util
import io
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

from sels.agent_api import AgentRegistry  # noqa: E402

_spec = importlib.util.spec_from_file_location("sels_agent_audit", os.path.join(ROOT, "agent", "sels_agent.py"))
ag = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ag)

V4, V6, NET6 = "203.0.113.9", "2001:db8:1:2::5", "2001:db8:1:2::/64"


def proc(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


class AgentBase(unittest.TestCase):
    EXTRA = {}
    URL = "https://127.0.0.1:8787"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cfg = {"server_url": self.URL, "state_dir": self.tmp, "agent_id": "ag-0123456789abcdef",
               "secret": "s3cret", "ips": {"enabled": True, "backend": "dryrun"},
               "response": {"isolate": True, "kill": True, "isolate_allow_dns": False}}
        cfg.update(self.EXTRA)
        self.agent = ag.Agent(cfg, os.path.join(self.tmp, "agent.json"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


# ====================================================================== 4번: 나가는 연결 차단
class TestOutboundArgv(unittest.TestCase):
    def test_build_out_argv(self):
        self.assertEqual(ag.build_out_argv("windows", V4, True),
                         [["netsh", "advfirewall", "firewall", "add", "rule", "name=SelS_Block_Out_" + V4,
                           "dir=out", "action=block", "remoteip=" + V4, "enable=yes"]])
        self.assertEqual(ag.build_out_argv("windows", V4, False),
                         [["netsh", "advfirewall", "firewall", "delete", "rule", "name=SelS_Block_Out_" + V4]])
        self.assertEqual(ag.build_out_argv("iptables", V4, True),
                         [["iptables", "-w", "-I", "OUTPUT", "-d", V4, "-m", "comment", "--comment", "sels",
                           "-j", "DROP"]])   # 잠금 대기(-w) 추가
        self.assertEqual(ag.build_out_argv("iptables", V6, False)[0][:6], ["ip6tables", "-w", "-D", "OUTPUT", "-d", V6])
        # nft 테이블은 서버(inet sels)와 겹치지 않게 sels_agent 를 쓴다
        self.assertEqual(ag.build_out_argv("nft", V4, True),
                         [["nft", "add", "element", "inet", "sels_agent", "blockout4", "{", V4, "}"]])
        self.assertEqual(ag.build_out_argv("nft", V6, False),
                         [["nft", "delete", "element", "inet", "sels_agent", "blockout6", "{", V6, "}"]])
        self.assertEqual(ag.build_out_argv("dryrun", V4, True), [])
        for bad in ("1.2.3.4 -j ACCEPT", "1.2.3.0/24", "2001:db8::/48", "2001:db8:1:2::5/64"):
            with self.assertRaises(ValueError, msg=bad):
                ag.build_out_argv("iptables", bad, True)
            with self.assertRaises(ValueError, msg=bad):
                ag.build_argv("iptables", bad, True)

    def test_prefix_argv(self):
        self.assertEqual(ag.build_argv("nft", NET6, True)[0],
                         ["nft", "add", "element", "inet", "sels_agent", "block6net", "{", NET6, "}"])
        self.assertEqual(ag.build_out_argv("nft", NET6, True)[0][5], "blockout6net")
        self.assertEqual(ag.build_argv("iptables", NET6, True)[0][:6], ["ip6tables", "-w", "-I", "INPUT", "-s", NET6])
        self.assertEqual(ag.build_argv("windows", NET6, True)[0][5], "name=SelS_Block_2001:db8:1:2::_64")

    def test_nft_setup_has_output_chain_and_sets(self):
        flat = [" ".join(a) for a in ag.NFT_SETUP]
        self.assertTrue(any("chain inet sels_agent output" in x and "hook output" in x for x in flat))
        for s in ("block6net", "blockout4", "blockout6", "blockout6net"):
            self.assertTrue(any(f"add set inet sels_agent {s} " in x for x in flat), s)
        rules = [" ".join(a) for _, _, a in ag.NFT_RULES]
        self.assertIn("nft add rule inet sels_agent output ip daddr @blockout4 drop", rules)
        self.assertIn("nft add rule inet sels_agent output ip6 daddr @blockout6net drop", rules)
        self.assertIn("nft add rule inet sels_agent input ip6 saddr @block6net drop", rules)


class FwState:
    """iptables / netsh / nft 상태를 흉내 내는 가짜 실행기."""

    def __init__(self, fail=None):
        self.ipt, self.win, self.calls, self.fail = [], set(), [], fail or (lambda argv: False)
        self.nft_sets, self.nft_rules = {}, {"input": [], "forward": [], "output": []}

    def __call__(self, argv):
        self.calls.append(list(argv))
        if self.fail(argv):
            return proc(1, err=b"denied")
        if argv[0] in ("iptables", "ip6tables"):
            assert argv[1] == "-w", argv          # 잠금 대기 옵션이 항상 붙는다
            argv = [argv[0]] + list(argv[2:])
            if argv[1:3] == ["-n", "-L"]:         # DOCKER-USER 가 있는지 확인: 이 가짜 환경에는 없다
                return proc(1, err=b"No chain/target/match by that name")
            key = (argv[0], argv[2], tuple(argv[3:]))
            if argv[1] == "-C":
                return proc(0 if key in self.ipt else 1)
            if argv[1] == "-I":
                self.ipt.append(key)
                return proc()
            if key not in self.ipt:
                return proc(1, err=b"Bad rule")
            self.ipt.remove(key)
            return proc()
        if argv[0] == "netsh":
            name = argv[5]
            if argv[3] == "show":
                return proc(0 if name in self.win else 1)
            if argv[3] == "add":
                self.win.add(name)
                return proc()
            if name not in self.win:
                return proc(1, err=b"No rules match")
            self.win.discard(name)
            return proc()
        if argv[:3] == ["nft", "add", "set"]:
            self.nft_sets.setdefault(argv[5], set())
            return proc()
        if argv[:3] == ["nft", "list", "chain"]:
            return proc(out="\n".join(self.nft_rules[argv[5]]).encode())
        if argv[:3] == ["nft", "add", "rule"]:
            self.nft_rules[argv[5]].append(" ".join(argv[6:]))
            return proc()
        if argv[:3] == ["nft", "list", "set"]:
            if argv[5] not in self.nft_sets:
                return proc(1)
            return proc(out=("elements = { %s }" % ", ".join(sorted(self.nft_sets[argv[5]]))).encode())
        if argv[1:3] in (["add", "element"], ["delete", "element"]):
            s = self.nft_sets[argv[5]]
            if argv[1] == "add":
                s.add(argv[7])
            elif argv[7] in s:
                s.discard(argv[7])
            else:
                return proc(1, err=b"element does not exist")
            return proc()
        return proc()


class TestFirewallOutbound(unittest.TestCase):
    def run_fw(self, backend, st):
        return mock.patch.object(ag, "_run_argv", side_effect=st), ag.Firewall(backend)

    def test_iptables_both_directions_idempotent_and_removed(self):
        st = FwState()
        p, fw = self.run_fw("iptables", st)
        with p:
            self.assertTrue(fw.apply(V4, True, True)[0])
            self.assertTrue(fw.apply(V4, True, True)[0])
            # 중복 없이 한 개씩. 전달 경로(FORWARD)에도 출발지·목적지 규칙이 하나씩 붙는다
            self.assertEqual(sorted(k[1] for k in st.ipt), ["FORWARD", "FORWARD", "INPUT", "OUTPUT"])
            self.assertTrue(fw.apply(V6, True, False)[0])
            self.assertEqual([k[1] for k in st.ipt if k[0] == "ip6tables"], ["INPUT", "FORWARD"])
            self.assertTrue(fw.apply(V4, False)[0])                               # 해제는 양쪽 모두
            self.assertEqual([k for k in st.ipt if k[0] == "iptables"], [])
            n = len(st.calls)
            self.assertTrue(fw.apply(V4, False)[0])                               # 이미 없음
            self.assertFalse(any(c[2] == "-D" for c in st.calls[n:] if c[1] == "-w" and c[3] != "INPUT"))

    def test_windows_separate_rule_names(self):
        st = FwState()
        p, fw = self.run_fw("windows", st)
        with p:
            ok, msg = fw.apply(V4, True, True)
            self.assertTrue(ok, msg)
            self.assertEqual(st.win, {"name=SelS_Block_" + V4, "name=SelS_Block_Out_" + V4})
            adds = [c for c in st.calls if c[3] == "add"]
            self.assertEqual([c[6] for c in adds], ["dir=in", "dir=out"])
            fw.apply(V4, True, True)
            self.assertEqual(len([c for c in st.calls if c[3] == "add"]), 2)      # 다시 만들지 않는다
            # 들어오는 쪽만 있던 차단에 나중에 나가는 쪽을 더한다
            fw.apply("198.51.100.1", True, False)
            fw.apply("198.51.100.1", True, True)
            self.assertIn("name=SelS_Block_Out_198.51.100.1", st.win)
            self.assertTrue(fw.apply(V4, False)[0])
            self.assertNotIn("name=SelS_Block_Out_" + V4, st.win)
            self.assertNotIn("name=SelS_Block_" + V4, st.win)

    def test_nft_sets(self):
        st = FwState()
        p, fw = self.run_fw("nft", st)
        with p:
            self.assertTrue(fw.apply(V4, True, True)[0])
            self.assertTrue(fw.apply(NET6, True, True)[0])
            self.assertEqual((st.nft_sets["block4"], st.nft_sets["blockout4"]), ({V4}, {V4}))
            self.assertEqual((st.nft_sets["block6net"], st.nft_sets["blockout6net"]), ({NET6}, {NET6}))
            self.assertIn("ip daddr @blockout4 drop", st.nft_rules["output"])
            self.assertEqual(len(st.nft_rules["input"]), 3)
            fw2 = ag.Firewall("nft")                                              # 재시작: 규칙을 다시 넣지 않는다
            fw2.apply("198.51.100.1", True)
            self.assertEqual((len(st.nft_rules["input"]), len(st.nft_rules["output"])), (3, 3))
            self.assertEqual(st.nft_sets["blockout4"], {V4})                      # 옵션 없는 차단은 들어오는 쪽만
            self.assertTrue(fw2.apply(V4, False)[0])
            self.assertEqual((st.nft_sets["block4"], st.nft_sets["blockout4"]), ({"198.51.100.1"}, set()))

    def test_outbound_failure_rolls_back_new_inbound_rule(self):
        st = FwState(fail=lambda a: a[0] == "iptables" and a[2] == "-I" and a[3] == "OUTPUT")
        p, fw = self.run_fw("iptables", st)
        with p:
            ok, msg = fw.apply(V4, True, True)
        self.assertFalse(ok)
        self.assertIn("나가는 연결", msg)
        self.assertEqual(st.ipt, [])                                              # 기록 없는 규칙이 남지 않는다

    def test_outbound_failure_keeps_preexisting_inbound_rule(self):
        st = FwState()
        p, fw = self.run_fw("iptables", st)
        with p:
            fw.apply(V4, True, False)
            st.fail = lambda a: a[2] == "-I" and a[3] == "OUTPUT"
            self.assertFalse(fw.apply(V4, True, True)[0])
        self.assertEqual([k[1] for k in st.ipt], ["INPUT", "FORWARD"])            # 원래 있던 차단은 그대로


class TestAgentOutbound(AgentBase):
    def test_command_flag_controls_outbound(self):
        with mock.patch.object(self.agent.fw, "apply", return_value=(True, "ok")) as m:
            self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 5})
            self.agent.execute_command({"type": "block_ip", "ip": "203.0.113.10", "minutes": 5, "outbound": True})
            self.agent.execute_command({"type": "block_ip", "ip": "203.0.113.11", "minutes": 5, "outbound": "yes"})
        self.assertEqual([c.args for c in m.call_args_list],
                         [(V4, True, False), ("203.0.113.10", True, True), ("203.0.113.11", True, False)])
        self.assertEqual(self.agent.state.get("blocks_out"), {"203.0.113.10": 1})

    def test_restore_reapplies_outbound_and_unblock_forgets(self):
        self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 5, "outbound": True})
        self.agent.execute_command({"type": "block_ip", "ip": "203.0.113.10", "minutes": 5})
        with mock.patch.object(self.agent.fw, "apply", return_value=(True, "ok")) as m:
            self.agent.restore_blocks()
        self.assertEqual(sorted(c.args for c in m.call_args_list), [("203.0.113.10", True, False), (V4, True, True)])
        self.agent.execute_command({"type": "unblock_ip", "ip": V4})
        self.assertEqual(self.agent.state.get("blocks_out"), {})
        self.assertEqual(list(self.agent.state.get("blocks")), ["203.0.113.10"])

    def test_v6_prefix_command(self):
        ok, msg = self.agent.execute_command({"type": "block_ip", "ip": NET6, "minutes": 5})
        self.assertTrue(ok, msg)
        self.assertIn(NET6, self.agent.state.get("blocks"))
        for bad in ("2001:db8::/48", "203.0.113.0/24", "::/0", "fe80::/64", "2001:db8:1:2::/64 x"):
            self.assertFalse(self.agent.execute_command({"type": "block_ip", "ip": bad, "minutes": 5})[0], bad)
        self.assertTrue(self.agent.execute_command({"type": "unblock_ip", "ip": NET6})[0])
        self.assertEqual(self.agent.state.get("blocks"), {})

    def test_prefix_overlapping_protected_is_refused(self):
        prot = ag.parse_networks(["2001:db8:1:2::1/128", "2001:db8:5::/48"])
        with self.assertRaises(ValueError):
            ag.validate_target_ip(NET6, prot)                 # 보호 주소가 들어 있는 /64
        with self.assertRaises(ValueError):
            ag.validate_target_ip("2001:db8:5:1::/64", prot)  # 보호 대역 안의 /64
        self.assertEqual(ag.validate_target_ip("2001:db8:1:3::9/64", prot), "2001:db8:1:3::/64")
        self.assertEqual(ag.validate_target_ip("2001:db8:1:3::9/128", prot), "2001:db8:1:3::9")


class TestAgentOutboundConfig(AgentBase):
    EXTRA = {"ips": {"enabled": True, "backend": "dryrun", "block_outbound": True}}

    def test_config_turns_outbound_on(self):
        with mock.patch.object(self.agent.fw, "apply", return_value=(True, "ok")) as m:
            self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 5})
        self.assertEqual(m.call_args.args, (V4, True, True))


class TestServerCommand(unittest.TestCase):
    """서버가 만드는 명령: ips.block_outbound 가 켜져 있으면 outbound 를 실어 보낸다. 대역은 /64 이상 IPv6 만."""

    def setUp(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.db.close)

    def reg(self, outbound):
        resp = SimpleNamespace(fw=SimpleNamespace(outbound=outbound), minutes=60, mode="manual",
                               check_ip=lambda ip: ip, check_target=mock.Mock(side_effect=lambda t: t))
        return AgentRegistry(self.db, threading.RLock(), resp, {}), resp

    def test_outbound_flag(self):
        r, _ = self.reg(True)
        self.assertEqual(r._command_body("block_ip", {"ip": V4, "minutes": 5}),
                         {"ip": V4, "minutes": 5, "reason": "", "outbound": True})
        self.assertNotIn("outbound", r._command_body("unblock_ip", {"ip": V4}))
        self.assertNotIn("outbound", r._command_body("block_ip", {"ip": V4, "outbound": False}))
        r2, _ = self.reg(False)
        self.assertNotIn("outbound", r2._command_body("block_ip", {"ip": V4}))
        self.assertTrue(r2._command_body("block_ip", {"ip": V4, "outbound": True})["outbound"])

    def test_prefix_validation(self):
        r, resp = self.reg(False)
        self.assertEqual(r._command_body("block_ip", {"ip": "2001:db8:1:2::5/64"})["ip"], NET6)
        resp.check_target.assert_called_with(NET6)             # 화이트리스트 겹침 검사를 거친다
        for bad in ("203.0.113.0/24", "2001:db8::/48", "::/0", "fe80::/64"):
            with self.assertRaises(ValueError, msg=bad):
                r._command_body("block_ip", {"ip": bad})

    def test_signed_roundtrip_with_outbound(self):
        r, _ = self.reg(True)
        tok = r.create_enroll_token()["token"]
        a = r.enroll(tok, "web01")
        r.queue_command(a["agent_id"], "block_ip", {"ip": V4, "minutes": 5})
        item = r.pending_commands(a["agent_id"])[0]
        ok, why, cmd = ag.verify_command(a["secret"], item, a["agent_id"], time.time(), {})
        self.assertTrue(ok, why)
        self.assertIs(cmd["outbound"], True)


# ====================================================================== 5번: 격리 중 허용 범위
class TestIsolationPlan(unittest.TestCase):
    def plan(self, **kw):
        return ag.isolation_plan(["192.0.2.10", "2001:db8::10"], 8787, [ipaddress.ip_network("198.51.100.0/24")],
                                 ["192.0.2.53", "2001:db8::53", "127.0.0.53"], **kw)

    def test_dns_and_server_are_port_scoped(self):
        open_nets, scoped = self.plan()
        self.assertEqual([str(n) for n in open_nets], ["127.0.0.0/8", "::1/128", "198.51.100.0/24"])
        s = {(str(n), pr, po, sd) for n, pr, po, sd in scoped}
        self.assertEqual(s, {("192.0.2.10/32", "tcp", 8787, "remote"), ("2001:db8::10/128", "tcp", 8787, "remote"),
                             ("192.0.2.53/32", "udp", 53, "remote"), ("192.0.2.53/32", "tcp", 53, "remote"),
                             ("2001:db8::53/128", "udp", 53, "remote"), ("2001:db8::53/128", "tcp", 53, "remote")})
        # DNS·SOC 서버 주소는 '모든 포트' 목록에 없다
        for n in open_nets:
            for ip in ("192.0.2.10", "192.0.2.53"):
                self.assertFalse(n.version == 4 and ipaddress.ip_address(ip) in n)

    def test_pull_mode_opens_listen_port(self):
        _, scoped = self.plan(listen_port=8788)
        self.assertIn((ipaddress.ip_network("192.0.2.10/32"), "tcp", 8788, "local"), scoped)

    def test_requires_server(self):
        with self.assertRaises(ValueError):
            ag.isolation_plan([], 8787, [], ["192.0.2.53"])

    def test_nft_rules(self):
        open_nets, scoped = self.plan(listen_port=8788)
        flat = [" ".join(a) for a in ag.build_isolate_argv("nft", open_nets, scoped)]
        t = "nft add rule inet sels_isolate "
        for want in (t + "out ip daddr 192.0.2.10/32 tcp dport 8787 accept",
                     t + "in ip saddr 192.0.2.10/32 tcp sport 8787 accept",
                     t + "in ip saddr 192.0.2.10/32 tcp dport 8788 accept",
                     t + "out ip daddr 192.0.2.10/32 tcp sport 8788 accept",
                     t + "out ip daddr 192.0.2.53/32 udp dport 53 accept",
                     t + "out ip daddr 192.0.2.53/32 tcp dport 53 accept",
                     t + "in ip saddr 192.0.2.53/32 udp sport 53 accept",
                     t + "out ip6 daddr 2001:db8::53/128 udp dport 53 accept",
                     t + "out ip6 daddr 2001:db8::10/128 tcp dport 8787 accept"):
            self.assertIn(want, flat)
        # DNS·서버 주소를 포트 제한 없이 여는 규칙은 없다
        for x in flat:
            if x.endswith("accept") and ("192.0.2.53" in x or "192.0.2.10" in x or "2001:db8::" in x):
                self.assertRegex(x, r"(tcp|udp) (sport|dport) \d+ accept$", x)
        drop = flat.index(t + "in drop")
        self.assertTrue(all(i < drop for i, x in enumerate(flat) if x.endswith("accept")))
        self.assertEqual(flat[-2:], [t + "out drop", t + "fwd drop"])            # 전달 경로도 마지막에 막는다

    def test_nft_icmpv6_neighbour_discovery_only(self):
        flat = [" ".join(a) for a in ag.build_isolate_argv("nft", *self.plan())]
        t = "nft add rule inet sels_isolate "
        self.assertIn(t + "in ip6 hoplimit 255 icmpv6 type { 134, 135, 136 } accept", flat)
        self.assertIn(t + "out ip6 hoplimit 255 icmpv6 type { 133, 135, 136 } accept", flat)
        self.assertIn(t + "in ip6 saddr fe80::/10 icmpv6 type { 130 } accept", flat)
        self.assertIn(t + "out ip6 saddr fe80::/10 icmpv6 type { 131, 143 } accept", flat)
        # 3차 점검: 들어오는 ICMPv6 오류 알림(1~4, 패킷이 너무 큼 포함)과 DHCPv6(546<->547) 규칙이 더해졌다
        self.assertIn(t + "in icmpv6 type { 1, 2, 3, 4 } accept", flat)
        icmp = [x for x in flat if "icmp" in x]
        self.assertEqual(len(icmp), 5)                              # 그 밖의 ICMPv6(에코 등)는 열지 않는다
        self.assertFalse(any("128" in x or "129" in x for x in icmp))
        # 링크로컬 전체를 열지 않는다 (ICMPv6 종류나 DHCPv6 포트 쌍이 붙은 규칙뿐)
        self.assertFalse(any("fe80::/10" in x and "icmpv6" not in x and "udp sport 54" not in x for x in flat))

    def test_iptables_rules(self):
        open_nets, scoped = self.plan(listen_port=8788)
        argvs = ag.build_isolate_argv("iptables", open_nets, scoped)
        IN, OUT = "SELS_ISO_IN", "SELS_ISO_OUT"
        argvs = [[a[0]] + a[2:] for a in argvs if a[1] == "-w"]                  # 잠금 대기(-w)는 떼고 비교
        for want in (["iptables", "-A", OUT, "-d", "192.0.2.10/32", "-p", "tcp", "--dport", "8787", "-j", "ACCEPT"],
                     ["iptables", "-A", IN, "-s", "192.0.2.10/32", "-p", "tcp", "--sport", "8787", "-j", "ACCEPT"],
                     ["iptables", "-A", IN, "-s", "192.0.2.10/32", "-p", "tcp", "--dport", "8788", "-j", "ACCEPT"],
                     ["iptables", "-A", OUT, "-d", "192.0.2.53/32", "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
                     ["iptables", "-A", OUT, "-d", "192.0.2.53/32", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"],
                     ["ip6tables", "-A", OUT, "-d", "2001:db8::53/128", "-p", "udp", "--dport", "53", "-j", "ACCEPT"],
                     ["ip6tables", "-A", IN, "-p", "ipv6-icmp", "--icmpv6-type", "135", "-m", "hl", "--hl-eq", "255",
                      "-j", "ACCEPT"],
                     ["ip6tables", "-A", IN, "-p", "ipv6-icmp", "--icmpv6-type", "134", "-m", "hl", "--hl-eq", "255",
                      "-j", "ACCEPT"],
                     ["ip6tables", "-A", OUT, "-p", "ipv6-icmp", "--icmpv6-type", "133", "-m", "hl", "--hl-eq", "255",
                      "-j", "ACCEPT"],
                     ["ip6tables", "-A", OUT, "-s", "fe80::/10", "-p", "ipv6-icmp", "--icmpv6-type", "143",
                      "-j", "ACCEPT"]):
            self.assertIn(want, argvs)
        self.assertNotIn(["iptables", "-A", IN, "-s", "192.0.2.53/32", "-j", "ACCEPT"], argvs)
        self.assertNotIn(["iptables", "-A", IN, "-s", "192.0.2.10/32", "-j", "ACCEPT"], argvs)
        self.assertFalse(any(a[0] == "iptables" and "ipv6-icmp" in a for a in argvs))
        # ip6tables 에서 허용 규칙은 모두 DROP 보다 앞에 있다
        six = [a for a in argvs if a[0] == "ip6tables"]
        drop = six.index(["ip6tables", "-A", IN, "-j", "DROP"])
        self.assertTrue(all(i < drop for i, a in enumerate(six) if a[-1] == "ACCEPT" and a[2] == IN))

    def test_windows_rules_block_other_ports_on_dns_and_server(self):
        open_nets, scoped = self.plan(listen_port=8788)
        argvs = ag.build_isolate_argv("windows", open_nets, scoped)
        self.assertTrue(all(a[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"] and "action=block" in a
                            for a in argvs))
        self.assertEqual({a[5] for a in argvs}, {"name=SelS_Isolate_In", "name=SelS_Isolate_Out"})

        def rule(direction, ip, proto):
            # 3차 점검: 허용 포트가 같은 주소(IPv4·IPv6 DNS 서버 등)는 한 규칙의 remoteip 에 함께 적힌다
            got = [a for a in argvs if f"dir={direction}" in a and f"protocol={proto}" in a
                   and ip in next(x for x in a if x.startswith("remoteip="))[9:].split(",")]
            self.assertEqual(len(got), 1, (direction, ip, proto))
            return got[0]
        # DNS(=AD 에서는 도메인 컨트롤러): 53 번만 남기고 나가는 TCP·UDP 를 막는다 → SMB 445·LDAP 389·RDP 3389 차단
        self.assertIn("remoteport=0-52,54-65535", rule("out", "192.0.2.53", "tcp"))
        self.assertIn("remoteport=0-52,54-65535", rule("out", "192.0.2.53", "udp"))
        self.assertFalse(any(x.startswith(("localport=", "remoteport=")) for x in rule("in", "192.0.2.53", "tcp")))
        # SOC 서버: 실제 포트(8787)만. UDP 는 전부 차단. 풀 모드 수신 포트(8788)로 들어오는 것만 허용
        self.assertIn("remoteport=0-8786,8788-65535", rule("out", "192.0.2.10", "tcp"))
        self.assertFalse(any(x.startswith("remoteport=") for x in rule("out", "192.0.2.10", "udp")))
        self.assertIn("localport=0-8787,8789-65535", rule("in", "192.0.2.10", "tcp"))
        self.assertIn("remoteport=0-52,54-65535", rule("out", "2001:db8::53", "udp"))
        # 나머지 주소 전체 차단 규칙은 그대로이고, 허용 주소를 포함하지 않는다
        wide = [a for a in argvs if not any(x.startswith("protocol=") for x in a)]
        self.assertEqual(len(wide), 2)
        for a in wide:
            for rng in next(x for x in a if x.startswith("remoteip="))[9:].split(","):
                lo, hi = (ipaddress.ip_address(x) for x in (rng.split("-") * 2)[:2])   # 주소 하나짜리 표기도 받는다
                for keep in ("192.0.2.10", "192.0.2.53", "198.51.100.7", "127.0.0.1", "2001:db8::10"):
                    k = ipaddress.ip_address(keep)
                    self.assertFalse(lo.version == k.version and lo <= k <= hi, (keep, rng))

    def test_port_complement(self):
        self.assertEqual(ag._port_complement({53}), "0-52,54-65535")
        self.assertEqual(ag._port_complement({1, 65535}), "0,2-65534")
        self.assertEqual(ag._port_complement({53, 54, 8787}), "0-52,55-8786,8788-65535")
        self.assertEqual(ag._port_complement(set(range(0, 65536))), "")


class TestAgentIsolateScoped(AgentBase):
    URL = "https://192.0.2.10:9443"
    EXTRA = {"response": {"isolate": True, "isolate_allow_dns": True}}

    def test_isolate_scopes_dns_and_server(self):
        self.agent.fw.name = "nft"
        calls = []
        with mock.patch.object(ag, "dns_servers", return_value=["192.0.2.53"]), \
                mock.patch.object(ag, "_run_argv", side_effect=lambda a: calls.append(a) or proc()):
            ok, msg = self.agent.isolate(30)
        self.assertTrue(ok, msg)
        flat = [" ".join(a) for a in calls]
        self.assertTrue(any(x.endswith("out ip daddr 192.0.2.10/32 tcp dport 9443 accept") for x in flat))
        self.assertTrue(any(x.endswith("out ip daddr 192.0.2.53/32 udp dport 53 accept") for x in flat))
        self.assertFalse(any("192.0.2.53" in x and "53 accept" not in x for x in flat))
        self.assertFalse(any("192.0.2.10" in x and "9443 accept" not in x for x in flat))
        iso = self.agent.state.get("isolation")
        self.assertEqual(iso["open"], ["127.0.0.0/8", "::1/128"])
        self.assertIn(["192.0.2.53/32", "udp", 53, "remote"], iso["scoped"])
        self.assertIn("192.0.2.10/32", iso["allow"])            # 화면용 목록에는 대역만
        self.assertIn("192.0.2.10/32 tcp/9443", msg)
        # 재부팅 뒤 복원도 같은 포트 제한으로
        calls.clear()
        with mock.patch.object(ag, "_run_argv", side_effect=lambda a: calls.append(a) or proc()):
            self.agent.restore_isolation()
        flat2 = [" ".join(a) for a in calls]
        self.assertEqual([x for x in flat if " add rule " in x], [x for x in flat2 if " add rule " in x])

    def test_legacy_state_still_restores(self):
        self.agent.fw.name = "nft"
        with self.agent.state.lock:
            self.agent.state.data["isolation"] = {"since": 1, "expires": int(time.time()) + 600, "backend": "nft",
                                                  "allow": ["127.0.0.0/8", "192.0.2.10/32"], "reason": ""}
        calls = []
        with mock.patch.object(ag, "_run_argv", side_effect=lambda a: calls.append(a) or proc()):
            self.agent.restore_isolation()
        self.assertTrue(any("192.0.2.10/32" in " ".join(a) for a in calls))

    def test_tampered_state_is_rejected(self):
        for bad in ([["192.0.2.9/32", "tcp", 0, "remote"]], [["192.0.2.9/32", "icmp", 1, "remote"]],
                    [["192.0.2.9/32", "tcp", "22; id", "remote"]], [["x", "tcp", 22, "remote"]], [["a", "b"]]):
            with self.assertRaises((ValueError, TypeError), msg=bad):
                ag.parse_scoped(bad)


# ====================================================================== 6번: 시계
class Resp:
    def __init__(self, status, body):
        self.status, self._b = status, body

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code, obj):
    return ag.urlerror.HTTPError("https://x/", code, "x", {}, io.BytesIO(json.dumps(obj).encode()))


class TestClock(AgentBase):
    def spoof(self, server_time):
        """서명 없는 401 bad_timestamp 응답 뒤 정상 응답."""
        seq = [http_error(401, {"error": "bad_timestamp", "server_time": server_time}), Resp(200, b"{}")]
        sent = []

        def urlopen(req, timeout=None, context=None):
            sent.append(int(req.get_header("X-timestamp")))
            r = seq.pop(0)
            if isinstance(r, Exception):
                raise r
            return r
        with mock.patch.object(ag.urlrequest, "urlopen", side_effect=urlopen):
            status, _ = self.agent.request("POST", ag.API + "/heartbeat", b"{}")
        return status, sent

    def test_unsigned_server_time_does_not_move_expiry_clock(self):
        status, sent = self.spoof(time.time() + 30 * 86400)        # 30일 뒤라고 속인다
        self.assertEqual(status, 200)
        self.assertAlmostEqual(sent[1], time.time() + 30 * 86400, delta=5)   # 요청 서명 시각은 맞춘다(서버가 받게)
        self.assertEqual(self.agent.clock_offset, 0.0)
        self.assertAlmostEqual(self.agent.now(), time.time(), delta=2)       # 만료에 쓰는 시계는 그대로

    def test_spoofed_time_does_not_release_block_or_isolation(self):
        self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 60})
        self.assertTrue(self.agent.isolate(60)[0])
        self.spoof(time.time() + 30 * 86400)
        self.agent.expire_blocks()
        self.assertIn(V4, self.agent.state.get("blocks"))
        self.assertTrue(self.agent.state.get("isolation"))

    def test_garbage_server_time_is_ignored(self):
        for bad in ("abc", None, [1], 1e300, float("inf")):
            self.agent._sign_offset = None
            body = json.dumps({"error": "bad_timestamp", "server_time": bad}).replace("Infinity", "1e999")
            err = ag.urlerror.HTTPError("https://x/", 401, "x", {}, io.BytesIO(body.encode()))
            with mock.patch.object(ag.urlrequest, "urlopen", side_effect=err):
                status, _ = self.agent.request("POST", ag.API + "/heartbeat", b"{}")
            self.assertEqual(status, 401, bad)
            self.assertIsNone(self.agent._sign_offset, bad)
            self.assertEqual(self.agent.clock_offset, 0.0)

    def test_signed_offset_is_bounded(self):
        self.assertTrue(self.agent.set_clock_offset(120))
        self.assertEqual(self.agent.clock_offset, 120)
        for bad in (301, -301, 86400, float("nan"), float("inf"), "x", None):
            self.assertFalse(self.agent.set_clock_offset(bad), bad)
        self.assertEqual(self.agent.clock_offset, 120)
        self.assertTrue(self.agent.set_clock_offset(-300))

    def test_signed_pull_time_is_bounded(self):
        self.agent.pull_allow = [ipaddress.ip_network("127.0.0.1/32")]

        def pull(server_time):
            body = json.dumps({"server_time": server_time}).encode()
            ts, nonce = int(time.time()), uuid.uuid4().hex
            h = {"X-Agent-Id": self.agent.agent_id, "X-Timestamp": str(ts), "X-Nonce": nonce,
                 "X-Signature": ag.sign_request(self.agent.secret, "SRV", ag.PULL_PATH, ts, nonce, body)}
            return self.agent.pull_exchange("127.0.0.1", h, body)[0]
        self.assertEqual(pull(time.time() + 100), 200)
        self.assertAlmostEqual(self.agent.clock_offset, 100, delta=3)
        self.assertEqual(pull(time.time() + 7200), 200)             # 서명돼 있어도 한도를 넘으면 반영하지 않는다
        self.assertAlmostEqual(self.agent.clock_offset, 100, delta=3)

    def test_expiry_uses_monotonic_deadline(self):
        self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 10})
        self.assertTrue(self.agent.isolate(10)[0])
        real_time, real_mono = time.time, time.monotonic
        # 시스템 시각만 1년 앞당겨도(단조 시계는 그대로) 풀리지 않는다
        with mock.patch.object(ag.time, "time", lambda: real_time() + 365 * 86400):
            self.agent.expire_blocks()
        self.assertIn(V4, self.agent.state.get("blocks"))
        self.assertTrue(self.agent.state.get("isolation"))
        # 실제로 시간이 흐르면(단조 시계 +601초) 풀린다
        with mock.patch.object(ag.time, "monotonic", lambda: real_mono() + 601):
            self.agent.expire_blocks()
        self.assertEqual(self.agent.state.get("blocks"), {})
        self.assertIsNone(self.agent.state.get("isolation"))

    def test_after_restart_remaining_time_comes_from_state(self):
        self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 10})
        self.agent.execute_command({"type": "block_ip", "ip": "203.0.113.10", "minutes": 10})
        self.agent._deadlines.clear()                                # 재시작: 메모리의 기한이 사라짐
        with self.agent.state.lock:
            self.agent.state.data["blocks"]["203.0.113.10"] = int(time.time()) - 5
        self.agent.expire_blocks()
        self.assertEqual(list(self.agent.state.get("blocks")), [V4])
        real_mono = time.monotonic
        with mock.patch.object(ag.time, "monotonic", lambda: real_mono() + 601):
            self.agent.expire_blocks()
        self.assertEqual(self.agent.state.get("blocks"), {})

    def test_permanent_block_never_expires(self):
        self.agent.execute_command({"type": "block_ip", "ip": V4, "minutes": 0})
        real_mono = time.monotonic
        with mock.patch.object(ag.time, "monotonic", lambda: real_mono() + 10 ** 9):
            self.agent.expire_blocks()
        self.assertIn(V4, self.agent.state.get("blocks"))


# ====================================================================== Windows 이벤트 조회 실행 방식
class TestWinPoll(unittest.TestCase):
    def test_script_goes_through_stdin(self):
        src = ag.WinEventSource(ag.Sink(), SimpleNamespace(get=lambda k, d=None: {}), {"Security": [4624, 4625]})
        seen = {}

        def fake(argv, **kw):
            seen["argv"], seen["kw"] = argv, kw
            return proc(out=b'[{"Channel":"Security","Bookmark":5}]')
        with mock.patch.object(ag.subprocess, "run", side_effect=fake):
            out = src.poll()
        self.assertEqual(out, [{"Channel": "Security", "Bookmark": 5}])
        self.assertEqual(seen["argv"], ["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"])
        low = " ".join(seen["argv"]).lower()
        for bad in ("-encodedcommand", "-enc", "bypass", "-executionpolicy", "-e ", "hidden"):
            self.assertNotIn(bad, low + " ")
        self.assertIs(seen["kw"].get("shell"), False)
        data = seen["kw"]["input"]
        self.assertIn(b"Get-WinEvent", data)
        self.assertIn(b"EventID=$_", data)
        self.assertIn(b'"name": "Security"', data)

    def test_stdin_bytes_are_ascii_without_blank_or_comment_lines(self):
        script = ag.build_ps_script(ag.DEFAULT_WIN_CHANNELS, {"Security": 77})
        data = ag.ps_stdin_bytes(script)
        text = data.decode("ascii")                                  # ASCII 가 아니면 여기서 실패
        self.assertTrue(text.endswith("\n\n"))                       # 마지막 빈 줄이 있어야 블록이 실행된다
        body = text[:-2].split("\n")
        self.assertTrue(all(ln.strip() for ln in body))              # 중간에 빈 줄 없음
        self.assertFalse(any(ln.lstrip().startswith("#") for ln in body))
        self.assertIn("$n.'#text'", text)                            # 따옴표 안의 # 는 지우지 않는다
        self.assertIn("if ($topId -lt $last) { $last = 0 }", text)
        self.assertEqual(text.count("@'"), 1)
        self.assertEqual(text.count("\n'@\n"), 1)
        spec = json.loads(text.split("@'\n", 1)[1].split("\n'@", 1)[0])
        self.assertEqual({c["name"] for c in spec}, set(ag.DEFAULT_WIN_CHANNELS))
        self.assertTrue(text.rstrip().endswith("ConvertTo-Json -InputObject @($res) -Depth 4 -Compress"))

    def test_no_encoded_command_left_in_agent_source(self):
        with open(os.path.join(ROOT, "agent", "sels_agent.py"), encoding="utf-8") as f:
            code = "\n".join(ln for ln in f.read().splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn('"-EncodedCommand"', code)
        self.assertNotIn('"Bypass"', code)


if __name__ == "__main__":
    unittest.main()
