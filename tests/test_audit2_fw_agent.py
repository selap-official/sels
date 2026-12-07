"""2차 점검 지적 수정 확인 (에이전트, agent/sels_agent.py).

1 밖에서 nft 테이블이 지워진 뒤 복구      2 컨테이너로 전달되는 연결(forward) 차단·격리
3 nft 테이블 이름을 서버와 분리           4 겹치는 IPv6 대역
5 Windows 격리 중 이웃 탐색·DHCP 유지, DNS·SOC 서버 주소의 다른 프로토콜 차단
6 iptables -w, IPv6 없는 서버의 ip6tables 11 journald sshd-session·sshd-auth   12 풀 모드 서명 형식

외부 명령(netsh/nft/iptables/powershell)은 실행하지 않는다: 명령 목록만 만들거나 가짜 실행기를 주입한다.
python -m unittest tests/test_audit2_fw_agent.py
"""
import importlib.util
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

_spec = importlib.util.spec_from_file_location("sels_agent_audit2", os.path.join(ROOT, "agent", "sels_agent.py"))
ag = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ag)

V4, V4B, V4C, V6 = "203.0.113.9", "203.0.113.10", "203.0.113.11", "2001:db8:1:2::5"
NET6, NET6B, SUB80 = "2001:db8:1:2::/64", "2001:db8:1:3::/64", "2001:db8:1:2:3::/80"
T = "sels_agent"


def proc(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def bounds(t):
    n = ipaddress.ip_network(t, strict=False)
    return int(n.network_address), int(n.broadcast_address)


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


# ====================================================================== 가짜 nft
class Nft:
    """nft 흉내 (테이블 여러 개). interval 집합(이름이 net 으로 끝남)은 겹치는 원소를 거부한다."""
    NOENT = b"Error: Could not process rule: No such file or directory"

    def __init__(self):
        self.tables, self.calls = {}, []
        self.legacy = None        # `nft -a list table inet sels` 출력 (None 이면 테이블 없음)
        self.legacy_after = None  # 정리한 뒤 `nft list table inet sels` 출력

    def flush(self):
        """`nft flush ruleset` 을 누가 실행한 상황."""
        self.tables.clear()

    def sets(self, table=T):
        return self.tables[table]["sets"]

    def chains(self, table=T):
        return self.tables[table]["chains"]

    def _elem(self, verb, table, name, text):
        t = self.tables.get(table)
        if t is None or name not in t["sets"]:
            return proc(1, err=self.NOENT)
        s = t["sets"][name]
        for e in text.split(", "):
            if verb == "add":
                if name.endswith("net"):
                    lo, hi = bounds(e)
                    for x in s:
                        a, b = bounds(x)
                        if x != e and not (hi < a or b < lo):
                            return proc(1, err=b"Error: Could not process rule: File exists")
                s.add(e)
            elif e in s:
                s.discard(e)
            else:
                return proc(1, err=self.NOENT)
        return proc()

    def __call__(self, argv):
        self.calls.append(list(argv))
        a = argv
        if a[1:3] == ["delete", "element"] and ";" in a:  # 한 번의 실행으로 여러 명령: 하나라도 실패하면 전부 없던 일
            saved = {k: {n: set(v) for n, v in t["sets"].items()} for k, t in self.tables.items()}
            i = a.index(";")
            for part in (a[:i], ["nft"] + a[i + 1:]):
                p = self._elem(part[1], part[4], part[5], part[7])
                if p.returncode:
                    for k, v in saved.items():
                        self.tables[k]["sets"] = v
                    return p
            return proc()
        if a[1:5] == ["-a", "list", "table", "inet"] or a[1:4] == ["list", "table", "inet"]:
            text = self.legacy if a[1] == "-a" else self.legacy_after
            if a[-1] != "sels" or text is None:
                return proc(1, err=self.NOENT)
            return proc(out=text.encode())
        if a[1] == "delete" and a[2] in ("rule", "chain", "set", "table"):
            return proc()
        if a[1:3] == ["add", "table"]:
            self.tables.setdefault(a[4], {"chains": {}, "sets": {}})
            return proc()
        t = self.tables.get(a[4])
        if t is None:
            return proc(1, err=self.NOENT)
        if a[1:3] == ["add", "chain"]:
            t["chains"].setdefault(a[5], [])
        elif a[1:3] == ["add", "set"]:
            t["sets"].setdefault(a[5], set())
        elif a[1:3] == ["add", "rule"]:
            t["chains"][a[5]].append(" ".join(a[6:]))
        elif a[1:3] == ["list", "chain"]:
            if a[5] not in t["chains"]:
                return proc(1, err=self.NOENT)
            return proc(out=("chain %s {\n%s\n}" % (a[5], "\n".join(t["chains"][a[5]]))).encode())
        elif a[1:3] == ["list", "set"]:
            if a[5] not in t["sets"]:
                return proc(1, err=self.NOENT)
            e = sorted(t["sets"][a[5]])
            return proc(out=("set %s {\n%s}" % (a[5], " elements = { %s }\n" % ", ".join(e) if e else "")).encode())
        elif a[1:3] in (["add", "element"], ["delete", "element"]):
            return self._elem(a[1], a[4], a[5], a[7])
        else:
            return proc(1, err=b"?")
        return proc()


def patched(fake):
    return mock.patch.object(ag, "_run_argv", side_effect=fake)


# ====================================================================== 3번: 테이블 이름
class TestNftTableName(unittest.TestCase):
    def test_agent_uses_its_own_table(self):
        """서버(inet sels, 우선순위 -10)와 같은 테이블·체인 이름을 쓰면 나중에 뜬 쪽의 체인 추가가 거부된다."""
        flat = [" ".join(a) for a in ag.NFT_SETUP]
        self.assertEqual(flat[0], "nft add table inet sels_agent")
        self.assertTrue(all(a[4] == T for a in ag.NFT_SETUP))
        self.assertTrue(all(argv[4] == T for _, _, argv in ag.NFT_RULES))
        self.assertEqual(ag.build_argv("nft", V4, True)[0][4], T)
        self.assertEqual(ag.build_out_argv("nft", V4, False)[0][4], T)
        self.assertNotEqual(ag.NFT_TABLE, ag.NFT_ISO_TABLE)
        from sels import firewall as srv
        self.assertNotEqual(ag.NFT_TABLE, srv.NFT_TABLE)                        # 서버 테이블과 다르다

    LEGACY_ONLY_AGENT = """table inet sels { # handle 7
	set block4 { # handle 3
		type ipv4_addr
		elements = { 203.0.113.9 }
	}
	set blockout6net { # handle 8
		type ipv6_addr
		flags interval
	}
	chain input { # handle 1
		type filter hook input priority filter; policy accept;
		ip saddr @block4 drop # handle 9
		ip6 saddr @block6net drop # handle 11
	}
	chain output { # handle 2
		type filter hook output priority 0; policy accept;
		ip daddr @blockout4 drop # handle 12
	}
}"""

    def test_cleanup_of_old_agent_table(self):
        cmds = ag.nft_legacy_cleanup_argv(self.LEGACY_ONLY_AGENT)
        d = ["nft", "delete"]
        self.assertEqual(cmds, [
            d + ["rule", "inet", "sels", "input", "handle", "9"],
            d + ["rule", "inet", "sels", "input", "handle", "11"],
            d + ["chain", "inet", "sels", "input"],
            d + ["rule", "inet", "sels", "output", "handle", "12"],
            d + ["chain", "inet", "sels", "output"],
            d + ["set", "inet", "sels", "block4"],
            d + ["set", "inet", "sels", "blockout6net"]])

    SERVER_ONLY = """table inet sels { # handle 2
	set blocked4 { # handle 1
		type ipv4_addr
		flags timeout
		elements = { 198.51.100.7 }
	}
	set blocked6net { # handle 3
		type ipv6_addr
		flags interval
	}
	chain input { # handle 4
		type filter hook input priority filter - 10; policy accept;
		ip saddr @blocked4 counter packets 3 bytes 180 drop # handle 7
		ip6 saddr @blocked6net counter packets 0 bytes 0 drop # handle 8
	}
	chain forward { # handle 5
		type filter hook forward priority -10; policy accept;
		ip saddr @blocked4 counter packets 0 bytes 0 drop # handle 9
	}
	chain output { # handle 6
		type filter hook output priority filter - 10; policy accept;
	}
}"""

    def test_server_table_is_left_alone(self):
        self.assertEqual(ag.nft_legacy_cleanup_argv(self.SERVER_ONLY), [])      # 빈 output 체인(서버 것)도 지우지 않는다

    MIXED = """table inet sels { # handle 2
	set blocked4 { # handle 1
		type ipv4_addr
	}
	set block4 { # handle 20
		type ipv4_addr
	}
	chain input { # handle 4
		type filter hook input priority 0; policy accept;
		ip saddr @block4 drop # handle 21
		ip saddr @blocked4 counter packets 3 bytes 180 drop # handle 30
	}
	chain forward { # handle 5
		type filter hook forward priority -10; policy accept;
		ip saddr @blocked4 counter packets 0 bytes 0 drop # handle 9
	}
}"""

    def test_shared_chain_keeps_server_rules(self):
        """예전 에이전트가 먼저 만든 체인에 서버가 규칙을 얹은 경우: 에이전트 규칙·집합만 지운다."""
        self.assertEqual(ag.nft_legacy_cleanup_argv(self.MIXED),
                         [["nft", "delete", "rule", "inet", "sels", "input", "handle", "21"],
                          ["nft", "delete", "set", "inet", "sels", "block4"]])

    def test_cleanup_runs_once_and_drops_only_an_empty_table(self):
        for after, expect_table_delete in (("table inet sels {\n}", True),
                                           ("table inet sels {\n\tchain forward {\n\t}\n}", False)):
            f = Nft()
            f.legacy, f.legacy_after = self.LEGACY_ONLY_AGENT, after
            fw = ag.Firewall("nft")
            with patched(f), self.assertLogs("sels-agent", "WARNING"):
                self.assertTrue(fw.apply(V4, True)[0])
                self.assertTrue(fw.apply(V4B, True)[0])
            old = [c for c in f.calls if c[1] == "delete" and "sels" in c]
            self.assertEqual(len([c for c in f.calls if c[1] == "-a"]), 1)       # 시작할 때 한 번만 본다
            self.assertEqual(["nft", "delete", "table", "inet", "sels"] in old, expect_table_delete)
            self.assertEqual(len([c for c in old if c[2] in ("rule", "chain", "set")]), 7)
            self.assertEqual(f.sets()["block4"], {V4, V4B})                     # 차단은 새 테이블에 들어간다

    def test_no_old_table_no_cleanup(self):
        f = Nft()
        fw = ag.Firewall("nft")
        with patched(f):
            self.assertTrue(fw.apply(V4, True)[0])
        self.assertFalse(any(c[1] == "delete" for c in f.calls))


# ====================================================================== 1번: 복구
class TestNftRecovery(unittest.TestCase):
    def test_flush_ruleset_then_block_recovers_and_reapplies(self):
        f = Nft()
        fw = ag.Firewall("nft")
        with patched(f):
            self.assertTrue(fw.apply(V4, True, True)[0])
            self.assertTrue(fw.apply(NET6, True)[0])
            f.flush()
            with self.assertLogs("sels-agent", "WARNING"):
                ok, msg = fw.apply(V4B, True)
            self.assertTrue(ok, msg)
            self.assertEqual(sorted(f.chains()), ["forward", "input", "output"])
            self.assertEqual((f.sets()["block4"], f.sets()["blockout4"]), ({V4, V4B}, {V4}))
            self.assertEqual(f.sets()["block6net"], {NET6})

    def test_setup_failure_is_reported_and_retried_next_time(self):
        f = Nft()
        state = {"deny": True}

        def h(argv):
            if state["deny"] and argv[1:3] == ["add", "table"]:
                return proc(1, err=b"Operation not permitted")
            return f(argv)
        fw = ag.Firewall("nft")
        with patched(h):
            ok, msg = fw.apply(V4, True)
            self.assertFalse(ok)
            self.assertIn("nft 초기화 실패", msg)
            state["deny"] = False
            self.assertTrue(fw.apply(V4, True)[0])                             # 다음 호출에서 다시 준비한다

    def test_periodic_check_restores_flushed_rules(self):
        f = Nft()
        fw = ag.Firewall("nft")
        with patched(f):
            fw.apply(V4, True)
            f.chains()["input"].clear()                                        # 체인은 남고 규칙만 지워진 경우
            fw.apply(V4B, True)
            self.assertEqual(f.chains()["input"], [])
            with self.assertLogs("sels-agent", "WARNING"):
                fw.verify()
            self.assertEqual(len(f.chains()["input"]), 3)


class TestAgentRecovery(AgentBase):
    def block(self, ip, **kw):
        return self.agent.execute_command(dict({"type": "block_ip", "ip": ip, "minutes": 30}, **kw))

    def test_agent_reapplies_state_blocks_after_flush(self):
        self.agent.fw.name = "nft"
        f = Nft()
        with patched(f):
            self.assertTrue(self.block(V4, outbound=True)[0])
            self.assertTrue(self.block(V4B)[0])
            self.agent.fw._want.clear()                 # 방화벽 객체의 기억이 없어도 상태 파일 목록으로 복구한다
            f.flush()
            with self.assertLogs("sels-agent", "WARNING"):
                ok, msg = self.block(V4C)
            self.assertTrue(ok, msg)
            self.assertEqual((f.sets()["block4"], f.sets()["blockout4"]), ({V4, V4B, V4C}, {V4}))

    def test_unblock_after_flush_does_not_bring_the_address_back(self):
        self.agent.fw.name = "nft"
        f = Nft()
        with patched(f):
            self.block(V4)
            self.block(V4B)
            f.flush()
            with self.assertLogs("sels-agent", "WARNING"):
                ok, msg = self.agent.execute_command({"type": "unblock_ip", "ip": V4})
            self.assertTrue(ok, msg)
            self.assertEqual(f.sets()["block4"], {V4B})
        self.assertEqual(list(self.agent.state.get("blocks")), [V4B])

    def test_periodic_verify_from_main_loop(self):
        self.agent.fw.name = "nft"
        f = Nft()
        with patched(f):
            self.block(V4)
            f.flush()
            self.agent.expire_blocks()                                         # 점검 시각 전: 아무것도 하지 않는다
            self.assertEqual(f.tables, {})
            self.agent._next_verify = 0
            with self.assertLogs("sels-agent", "WARNING"):
                self.agent.expire_blocks()
            self.assertEqual(f.sets()["block4"], {V4})
            self.assertGreater(self.agent._next_verify, time.monotonic() + 200)


# ====================================================================== 4번: 겹치는 대역
class TestNftOverlap(unittest.TestCase):
    def test_interval_sets_declare_auto_merge(self):
        flat = [" ".join(a) for a in ag.NFT_SETUP]
        for s in ("block6net", "blockout6net"):
            self.assertIn("nft add set inet sels_agent %s { type ipv6_addr ; flags interval ; auto-merge ; }" % s,
                          flat)
        self.assertIn("nft add set inet sels_agent block6 { type ipv6_addr ; }", flat)

    def test_old_nft_without_auto_merge_still_sets_up(self):
        f = Nft()

        def h(argv):
            if "auto-merge" in argv:
                f.calls.append(list(argv))
                return proc(1, err=b"Error: syntax error, unexpected string")
            return f(argv)
        fw = ag.Firewall("nft")
        with patched(h):
            self.assertTrue(fw.apply(NET6, True)[0])
            self.assertTrue(fw.apply(SUB80, True)[0])
        self.assertIn(["nft", "add", "set", "inet", T, "block6net", "{", "type", "ipv6_addr", ";",
                       "flags", "interval", ";", "}"], f.calls)
        self.assertEqual(f.sets()["block6net"], {NET6})

    def test_narrower_and_wider_prefixes(self):
        f = Nft()
        fw = ag.Firewall("nft")
        with patched(f):
            self.assertTrue(fw.apply(NET6, True, True)[0])
            ok, msg = fw.apply(SUB80, True, True)              # 이미 막힌 대역 안의 더 좁은 대역: 실패가 아니다
            self.assertTrue(ok, msg)
            self.assertEqual((f.sets()["block6net"], f.sets()["blockout6net"]), ({NET6}, {NET6}))
            self.assertTrue(fw.exists(SUB80))
            self.assertTrue(fw.apply(NET6, False)[0])          # 넓은 쪽을 풀면 따로 건 좁은 쪽은 남는다
            self.assertEqual((f.sets()["block6net"], f.sets()["blockout6net"]), ({SUB80}, {SUB80}))
            ok, msg = fw.apply(NET6, True)                     # 좁은 것이 있는 채로 넓은 대역: 한 번의 실행으로 바꾼다
            self.assertTrue(ok, msg)
            self.assertEqual(f.sets()["block6net"], {NET6})
            self.assertIn(["nft", "delete", "element", "inet", T, "block6net", "{", SUB80, "}", ";",
                           "add", "element", "inet", T, "block6net", "{", NET6, "}"], f.calls)

    def test_unblock_from_a_merged_element_keeps_the_rest(self):
        f = Nft()
        fw = ag.Firewall("nft")
        with patched(f):
            fw.apply(V4, True)
            f.sets()["block6net"] = {"2001:db8:1:2::/63"}      # auto-merge 가 이웃한 /64 둘을 합친 모습
            self.assertTrue(fw.exists(NET6))
            self.assertTrue(fw.apply(NET6, False)[0])
            self.assertEqual(f.sets()["block6net"], {NET6B})

    def test_file_exists_is_success_only_when_present(self):
        f = Nft()
        state = {"lie": False}

        def h(argv):
            if argv[1:3] == ["add", "element"]:
                if not state["lie"]:
                    f(argv)
                return proc(1, err=b"Error: Could not process rule: File exists")
            return f(argv)
        fw = ag.Firewall("nft")
        with patched(h):
            self.assertTrue(fw.apply(V4, True)[0])
            self.assertTrue(fw.apply(NET6, True)[0])
            state["lie"] = True
            self.assertFalse(fw.apply(V4B, True)[0])
            self.assertFalse(fw.apply(NET6B, True)[0])


# ====================================================================== 2·6번: 전달 경로, -w
class Ipt:
    V6_ERR = b"ip6tables v1.8.4 (legacy): can't initialize ip6tables table `filter': Address family not supported"

    def __init__(self, docker=("iptables",), no_v6=False):
        self.calls, self.no_v6 = [], no_v6
        self.chains = {b: {"INPUT": [], "FORWARD": [], "OUTPUT": []} for b in ("iptables", "ip6tables")}
        for b in docker:
            self.chains[b]["DOCKER-USER"] = [["-j", "RETURN"]]

    def __call__(self, argv):
        self.calls.append(list(argv))
        tool, rest = argv[0], argv[2:]
        assert argv[1] == "-w", argv
        if tool == "ip6tables" and self.no_v6:
            return proc(3, err=self.V6_ERR)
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
        if op == "-C":
            return proc(0 if spec in ch[rest[1]] else 1)
        if op == "-I":
            ch[rest[1]].insert(0, spec)
        elif op == "-A":
            ch[rest[1]].append(spec)
        elif op == "-D":
            if spec not in ch[rest[1]]:
                return proc(1, err=b"Bad rule")
            ch[rest[1]].remove(spec)
        return proc()


def spec(ip, flag="-s"):
    return [flag, ip, "-m", "comment", "--comment", "sels", "-j", "DROP"]


class TestForwardBlocking(unittest.TestCase):
    def test_nft_forward_chain_and_rules(self):
        flat = [" ".join(a) for a in ag.NFT_SETUP]
        self.assertIn("nft add chain inet sels_agent forward { type filter hook forward priority 0 ; "
                      "policy accept ; }", flat)
        rules = [" ".join(a) for _, _, a in ag.NFT_RULES]
        for r in ("forward ip saddr @block4 drop", "forward ip6 saddr @block6 drop", "forward ip6 saddr @block6net drop",
                  "forward ip daddr @blockout4 drop", "forward ip6 daddr @blockout6 drop",
                  "forward ip6 daddr @blockout6net drop"):
            self.assertIn("nft add rule inet sels_agent " + r, rules)
        self.assertEqual(ag.build_fwd_argv("nft", V4, True), [])                # 집합을 같이 보므로 따로 명령이 없다

    def test_build_fwd_argv(self):
        self.assertEqual(ag.build_fwd_argv("iptables", V4, True, False, "DOCKER-USER"),
                         [["iptables", "-w", "-I", "DOCKER-USER"] + spec(V4)])
        self.assertEqual(ag.build_fwd_argv("iptables", V6, False, True),
                         [["ip6tables", "-w", "-D", "FORWARD"] + spec(V6, "-d")])
        with self.assertRaises(ValueError):
            ag.build_fwd_argv("iptables", V4, True, False, "INPUT; reboot")
        with self.assertRaises(ValueError):
            ag.build_fwd_argv("iptables", "203.0.113.0/24", True)

    def test_iptables_uses_docker_user_else_forward_and_removes_cleanly(self):
        f = Ipt()                                              # iptables 에만 DOCKER-USER 가 있다
        fw = ag.Firewall("iptables")
        with patched(f):
            self.assertTrue(fw.apply(V4, True, True)[0])
            self.assertTrue(fw.apply(V4, True, True)[0])       # 멱등
            c4 = f.chains["iptables"]
            self.assertEqual(c4["INPUT"], [spec(V4)])
            self.assertEqual(c4["OUTPUT"], [spec(V4, "-d")])
            self.assertEqual(c4["DOCKER-USER"], [spec(V4, "-d"), spec(V4), ["-j", "RETURN"]])   # Docker 규칙보다 먼저
            self.assertEqual(c4["FORWARD"], [])
            self.assertTrue(fw.apply(V6, True)[0])
            c6 = f.chains["ip6tables"]
            self.assertEqual((c6["INPUT"], c6["FORWARD"]), ([spec(V6)], [spec(V6)]))            # 없으면 FORWARD
            # Docker 가 내려가 DOCKER-USER 가 FORWARD 로 바뀐 뒤에 건 차단도, 해제는 양쪽을 모두 본다
            c4["FORWARD"].append(spec(V4))
            self.assertTrue(fw.apply(V4, False)[0])
            self.assertEqual((c4["INPUT"], c4["OUTPUT"], c4["FORWARD"], c4["DOCKER-USER"]),
                             ([], [], [], [["-j", "RETURN"]]))
            self.assertTrue(fw.apply(V6, False)[0])
            self.assertEqual((c6["INPUT"], c6["FORWARD"]), ([], []))
        self.assertTrue(all(c[1] == "-w" for c in f.calls))                    # 6번: 모든 iptables 호출에 잠금 대기

    def test_forward_failure_does_not_lose_inbound_block(self):
        f = Ipt(docker=())

        def h(argv):
            if argv[2:4] == ["-I", "FORWARD"]:
                f.calls.append(list(argv))
                return proc(1, err=b"Permission denied")
            return f(argv)
        fw = ag.Firewall("iptables")
        with patched(h), self.assertLogs("sels-agent", "WARNING") as lg:
            ok, msg = fw.apply(V4, True)
        self.assertTrue(ok)
        self.assertIn("전달 경로", msg)
        self.assertEqual(f.chains["iptables"]["INPUT"], [spec(V4)])
        self.assertTrue(any("컨테이너" in m for m in lg.output))

    def test_iptables_periodic_verify_reapplies_lost_rules(self):
        f = Ipt(docker=())
        fw = ag.Firewall("iptables")
        with patched(f):
            fw.apply(V4, True, True)
            for name in ("INPUT", "OUTPUT", "FORWARD"):        # firewalld reload 등으로 규칙이 모두 사라짐
                f.chains["iptables"][name].clear()
            with self.assertLogs("sels-agent", "WARNING"):
                fw.verify()
            c4 = f.chains["iptables"]
            self.assertEqual((c4["INPUT"], c4["OUTPUT"]), ([spec(V4)], [spec(V4, "-d")]))
            self.assertEqual(len(c4["FORWARD"]), 2)


class TestForwardIsolation(unittest.TestCase):
    def plan(self):
        return ag.isolation_plan(["192.0.2.10", "2001:db8::10"], 8787, [ipaddress.ip_network("198.51.100.0/24")],
                                 ["192.0.2.53"])

    def test_nft_forward_hook(self):
        flat = [" ".join(a) for a in ag.build_isolate_argv("nft", *self.plan())]
        t = "nft add rule inet sels_isolate "
        self.assertIn("nft add chain inet sels_isolate fwd { type filter hook forward priority -10 ; "
                      "policy accept ; }", flat)
        self.assertIn(t + "fwd ip saddr { 127.0.0.0/8, 198.51.100.0/24 } accept", flat)
        self.assertIn(t + "fwd ip daddr { 127.0.0.0/8, 198.51.100.0/24 } accept", flat)
        self.assertEqual(flat[-1], t + "fwd drop")
        fwd = [x for x in flat if x.startswith(t + "fwd ")]
        # 전달 경로에는 SOC·DNS 서버 주소를 열지 않는다 (그 포트는 이 서버 자신만 쓴다)
        self.assertFalse(any("192.0.2.10" in x or "192.0.2.53" in x for x in fwd))
        self.assertTrue(all(x.endswith("accept") for x in fwd[:-1]))
        self.assertEqual(ag.isolate_cleanup_argv("nft"), [["nft", "delete", "table", "inet", "sels_isolate"]])

    def test_iptables_forward_jump_and_cleanup(self):
        open_nets, scoped = self.plan()
        argvs = ag.build_isolate_argv("iptables", open_nets, scoped, {"iptables": "DOCKER-USER"})
        self.assertTrue(all(a[1] == "-w" for a in argvs))                      # 6번
        F = "SELS_ISO_FWD"
        four = [a[2:] for a in argvs if a[0] == "iptables"]
        self.assertIn(["-N", F], four)
        self.assertIn(["-A", F, "-s", "198.51.100.0/24", "-j", "ACCEPT"], four)
        self.assertIn(["-A", F, "-d", "198.51.100.0/24", "-j", "ACCEPT"], four)
        self.assertEqual(four[-1], ["-I", "DOCKER-USER", "1", "-j", F])        # Docker 규칙보다 먼저
        self.assertLess(four.index(["-A", F, "-j", "DROP"]), four.index(["-I", "DOCKER-USER", "1", "-j", F]))
        six = [a[2:] for a in argvs if a[0] == "ip6tables"]
        self.assertEqual(six[-1], ["-I", "FORWARD", "1", "-j", F])             # 지정이 없으면 FORWARD
        self.assertFalse(any("192.0.2.53/32" in a and F in a for a in four))
        with self.assertRaises(ValueError):
            ag.build_isolate_argv("iptables", open_nets, scoped, {"iptables": "INPUT -j ACCEPT"})
        clean = ag.isolate_cleanup_argv("iptables")
        self.assertTrue(all(a[1] == "-w" for a in clean))
        for tool in ("iptables", "ip6tables"):
            for want in (["-D", "DOCKER-USER", "-j", F], ["-D", "FORWARD", "-j", F], ["-F", F], ["-X", F],
                         ["-D", "INPUT", "-j", "SELS_ISO_IN"], ["-X", "SELS_ISO_OUT"]):
                self.assertIn([tool, "-w"] + want, clean)


class TestAgentIsolationIptables(AgentBase):
    URL = "https://192.0.2.10:8787"

    def nets(self):
        return ag.isolation_plan(["192.0.2.10"], 8787, [], [])

    def test_applies_forward_jump_and_removes_everything(self):
        f = Ipt()
        with patched(f), mock.patch.object(ag, "ipv6_in_use", return_value=True):
            ok, msg = self.agent._apply_isolation("iptables", *self.nets())
            self.assertTrue(ok, msg)
            c4, c6 = f.chains["iptables"], f.chains["ip6tables"]
            self.assertEqual(c4["DOCKER-USER"][0], ["-j", "SELS_ISO_FWD"])
            self.assertEqual(c6["FORWARD"][0], ["-j", "SELS_ISO_FWD"])
            self.assertEqual(c4["SELS_ISO_FWD"][-1], ["-j", "DROP"])
            self.agent._run_all(ag.isolate_cleanup_argv("iptables"), ignore_errors=True)
            for c in (c4, c6):
                self.assertEqual(sorted(k for k in c if k.startswith("SELS")), [])
                self.assertEqual((c["INPUT"], c["OUTPUT"], c["FORWARD"]), ([], [], []))
            self.assertEqual(c4["DOCKER-USER"], [["-j", "RETURN"]])

    def test_ip6tables_failure_is_ignored_only_without_ipv6(self):
        """6번: IPv6 가 없는 서버에서 ip6tables 실패 때문에 격리 전체가 취소되던 문제."""
        f = Ipt(no_v6=True)
        with patched(f), mock.patch.object(ag, "ipv6_in_use", return_value=False), \
                self.assertLogs("sels-agent", "WARNING"):
            ok, msg = self.agent._apply_isolation("iptables", *self.nets())
        self.assertTrue(ok, msg)
        self.assertIn("IPv6", msg)
        self.assertEqual(f.chains["iptables"]["INPUT"][0], ["-j", "SELS_ISO_IN"])      # IPv4 격리는 걸려 있다
        f2 = Ipt(no_v6=True)
        with patched(f2), mock.patch.object(ag, "ipv6_in_use", return_value=True):
            ok, msg = self.agent._apply_isolation("iptables", *self.nets())
        self.assertFalse(ok)                                                               # IPv6 를 쓰는 서버에서는 실패
        self.assertIn("ip6tables", msg)
        self.assertNotIn("SELS_ISO_IN", f2.chains["iptables"])                         # 반쯤 걸린 격리는 되돌린다

    def test_ipv6_in_use_detection(self):
        self.assertFalse(ag.ipv6_in_use(exists=lambda p: False))
        self.assertFalse(ag.ipv6_in_use(exists=lambda p: True, read=lambda p: "1\n"))
        self.assertTrue(ag.ipv6_in_use(exists=lambda p: True, read=lambda p: "0\n"))

        def boom(path):
            raise OSError("denied")
        self.assertTrue(ag.ipv6_in_use(exists=lambda p: True, read=boom))       # 알 수 없으면 쓰는 것으로 본다


# ====================================================================== 5번: Windows 격리
def _in_remote(spec_text, ip):
    k = ipaddress.ip_address(ip)
    for part in spec_text.split(","):
        if "-" in part:
            lo, hi = (ipaddress.ip_address(x) for x in part.split("-"))
        else:
            n = ipaddress.ip_network(part)
            lo, hi = n.network_address, n.broadcast_address
        if lo.version == k.version and lo <= k <= hi:
            return True
    return False


def _in_ports(spec_text, port):
    for part in spec_text.split(","):
        lo, _, hi = part.partition("-")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def blocked(argvs, direction, remote, proto, lport=0, rport=0, icmp=None):
    """Windows 방화벽처럼 판단: 조건이 맞는 차단 규칙이 하나라도 있으면 막힌다.
    proto: 'tcp' | 'udp' | 'icmpv4' | 'icmpv6' | IP 프로토콜 번호."""
    for a in argvs:
        kv = dict(x.split("=", 1) for x in a[5:])
        if kv["dir"] != direction or not _in_remote(kv["remoteip"], remote):
            continue
        p = kv.get("protocol")
        if p is None:
            return True
        if p in ("tcp", "udp"):
            if p == proto and ("localport" not in kv or _in_ports(kv["localport"], lport)) \
                    and ("remoteport" not in kv or _in_ports(kv["remoteport"], rport)):
                return True
        elif p == "icmpv4":
            if proto == "icmpv4":
                return True
        elif p.startswith("icmpv6:"):
            if proto == "icmpv6" and icmp == int(p[7:].split(",")[0]):
                return True
        elif p.isdigit() and proto == int(p):
            return True
    return False


class TestWindowsIsolation(unittest.TestCase):
    SOC4, SOC6, DNS4, DNS6, DHCP = "192.0.2.10", "2001:db8::10", "192.0.2.53", "2001:db8::53", "192.0.2.1"

    def rules(self, dns=None, dhcp=None, listen_port=8788):
        open_nets, scoped = ag.isolation_plan(
            [self.SOC4, self.SOC6], 8787, [ipaddress.ip_network("198.51.100.0/24")],
            [self.DNS4, self.DNS6] if dns is None else dns, listen_port, [self.DHCP] if dhcp is None else dhcp)
        return ag.build_isolate_argv("windows", open_nets, scoped)

    def test_names_let_cleanup_remove_everything(self):
        argvs = self.rules()
        self.assertTrue(all(a[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"] and "action=block" in a
                            and a[-2:] == ["enable=yes", "profile=any"] for a in argvs))
        names = {a[5] for a in argvs}
        self.assertEqual(names, {"name=SelS_Isolate_In", "name=SelS_Isolate_Out"})
        self.assertEqual({c[5] for c in ag.isolate_cleanup_argv("windows")}, names)
        for a in argvs:                                        # 방향과 이름이 어긋나지 않는다
            self.assertEqual(a[5].rsplit("_", 1)[1].lower(), a[6][4:])

    def test_neighbour_discovery_and_router_advertisement_keep_working(self):
        r = self.rules()
        for t in (135, 136):                                   # 이웃 요청·광고: 양방향
            for d in ("in", "out"):
                self.assertFalse(blocked(r, d, "fe80::1", "icmpv6", icmp=t), (d, t))
            self.assertFalse(blocked(r, "out", "ff02::1:ff00:10", "icmpv6", icmp=t), t)   # 요청 대상 멀티캐스트
        self.assertFalse(blocked(r, "in", "fe80::1", "icmpv6", icmp=134))      # 라우터 광고 받기
        self.assertFalse(blocked(r, "out", "ff02::2", "icmpv6", icmp=133))     # 라우터 요청 보내기
        self.assertTrue(blocked(r, "out", "ff02::1", "icmpv6", icmp=134))      # 이 PC 가 라우터 행세를 하지는 못한다
        # 같은 링크의 SOC·DNS 서버 주소와도 이웃 요청·광고는 된다 (안 되면 서버를 찾지 못해 해제 명령도 못 받는다)
        for ip in (self.SOC6, self.DNS6):
            for d in ("in", "out"):
                self.assertFalse(blocked(r, d, ip, "icmpv6", icmp=135), ip)
                self.assertFalse(blocked(r, d, ip, "icmpv6", icmp=136), ip)

    def test_mld_keeps_working(self):
        r = self.rules()
        self.assertFalse(blocked(r, "in", "fe80::1", "icmpv6", icmp=130))      # 질의 받기
        for t in (131, 132, 143):
            self.assertFalse(blocked(r, "out", "ff02::16", "icmpv6", icmp=t), t)

    def test_dhcp_keeps_working(self):
        r = self.rules()
        self.assertFalse(blocked(r, "out", "255.255.255.255", "udp", lport=68, rport=67))   # 브로드캐스트 요청
        self.assertFalse(blocked(r, "out", self.DHCP, "udp", lport=68, rport=67))           # 갱신 (서버로 직접)
        self.assertFalse(blocked(r, "in", self.DHCP, "udp", lport=68, rport=67))            # 서버 응답
        self.assertFalse(blocked(r, "out", "ff02::1:2", "udp", lport=546, rport=547))       # DHCPv6 요청
        self.assertFalse(blocked(r, "in", "fe80::1", "udp", lport=546, rport=547))          # DHCPv6 응답
        # DHCP 포트 쌍이 아니면 같은 주소라도 막힌다
        self.assertTrue(blocked(r, "out", "255.255.255.255", "udp", lport=5000, rport=67))
        self.assertTrue(blocked(r, "out", "255.255.255.255", "udp", lport=68, rport=9))
        self.assertTrue(blocked(r, "out", self.DHCP, "udp", lport=68, rport=161))
        self.assertTrue(blocked(r, "out", self.DHCP, "tcp", lport=50000, rport=445))
        self.assertTrue(blocked(r, "in", self.DHCP, "udp", lport=68, rport=9999))
        self.assertTrue(blocked(r, "in", self.DHCP, "udp", lport=137, rport=67))
        self.assertTrue(blocked(r, "out", "ff02::fb", "udp", lport=5353, rport=5353))       # mDNS
        self.assertTrue(blocked(r, "out", "ff02::1:2", "udp", lport=546, rport=53))

    def test_link_local_neighbours_are_otherwise_cut(self):
        r = self.rules()
        for d in ("in", "out"):
            self.assertTrue(blocked(r, d, "fe80::1", "tcp", lport=445, rport=445), d)
            self.assertTrue(blocked(r, d, "fe80::1", "icmpv6", icmp=128), d)   # 에코 요청
            self.assertTrue(blocked(r, d, "fe80::1", "icmpv6", icmp=129), d)
            self.assertTrue(blocked(r, d, "fe80::1", 47), d)                   # GRE
            self.assertTrue(blocked(r, d, "255.255.255.255", "icmpv4"), d)
            self.assertTrue(blocked(r, d, "255.255.255.255", 2), d)            # IGMP

    def test_dns_and_soc_addresses_only_pass_their_ports(self):
        r = self.rules()
        self.assertFalse(blocked(r, "out", self.DNS4, "udp", lport=50000, rport=53))
        self.assertFalse(blocked(r, "out", self.DNS4, "tcp", lport=50000, rport=53))
        self.assertFalse(blocked(r, "out", self.DNS6, "udp", lport=50000, rport=53))
        self.assertFalse(blocked(r, "out", self.SOC4, "tcp", lport=50000, rport=8787))
        self.assertFalse(blocked(r, "out", self.SOC6, "tcp", lport=50000, rport=8787))
        self.assertFalse(blocked(r, "in", self.SOC4, "tcp", lport=8788, rport=40000))       # 풀 모드 수신 포트
        for ip in (self.DNS4, self.SOC4, self.DNS6, self.SOC6):
            self.assertTrue(blocked(r, "out", ip, "tcp", lport=50000, rport=445), ip)       # SMB
            self.assertTrue(blocked(r, "out", ip, "udp", lport=50000, rport=389), ip)
            for d in ("in", "out"):
                self.assertTrue(blocked(r, d, ip, 47), ip)                                  # GRE
                self.assertTrue(blocked(r, d, ip, 50), ip)                                  # ESP
                self.assertTrue(blocked(r, d, ip, 51), ip)                                  # AH
                self.assertTrue(blocked(r, d, ip, 41), ip)                                  # IPv6-in-IPv4
                self.assertTrue(blocked(r, d, ip, 132), ip)                                 # SCTP
        for ip in (self.DNS4, self.SOC4):
            for d in ("in", "out"):
                self.assertTrue(blocked(r, d, ip, "icmpv4"), ip)                            # ping
        for ip in (self.DNS6, self.SOC6):
            for d in ("in", "out"):
                self.assertTrue(blocked(r, d, ip, "icmpv6", icmp=128), ip)                  # ping6
                self.assertTrue(blocked(r, d, ip, "icmpv6", icmp=134), ip)                  # 라우터 광고는 링크 주소에서만

    def test_every_other_protocol_number_is_swept(self):
        # 256개 번호를 전부 막으면 netsh 를 500번 넘게 실행해 격리가 몇 분 걸린다. 터널·암호화·다른 전송 계층으로
        # 쓰이는 번호만 막는다 (WIN_SWEEP_PROTOCOLS). 여기 든 번호는 반드시 들어 있어야 한다.
        r = self.rules()
        self.assertLessEqual(len(r), 200)                      # 규칙 수가 다시 불어나지 않게
        for must in (4, 41, 47, 50, 51, 132):
            self.assertIn(must, ag.WIN_SWEEP_PROTOCOLS)
        for p in (1, 58) + tuple(ag.WIN_SWEEP_PROTOCOLS):
            for ip in (self.DNS4, self.SOC6):
                if (p == 1 and ":" in ip) or (p == 58 and ":" not in ip):
                    continue                                   # ICMP 는 IPv4 에만, ICMPv6 는 IPv6 에만 있다
                proto = "icmpv4" if p == 1 else p
                if p == 58:
                    self.assertTrue(blocked(r, "out", ip, "icmpv6", icmp=128))
                else:
                    self.assertTrue(blocked(r, "out", ip, proto), (p, ip))
                    self.assertTrue(blocked(r, "in", ip, proto), (p, ip))

    def test_everything_else_is_blocked_and_allowed_ranges_are_untouched(self):
        r = self.rules()
        wide = [a for a in r if not any(x.startswith("protocol=") for x in a)]
        self.assertEqual([a[6] for a in wide], ["dir=in", "dir=out"])
        self.assertEqual(r[:2], wide)                          # 주소 전체 차단이 가장 먼저 걸린다
        for ip in ("8.8.8.8", "10.0.0.5", "192.0.2.11", "224.0.0.251", "2001:db8::11", "2606:4700::1", "ff05::2",
                   "0.0.0.1", "fec0::1"):     # 3차 점검: 미지정 주소 0.0.0.0 자체는 구간에 넣지 않는다
            for d in ("in", "out"):
                self.assertTrue(blocked(r, d, ip, "tcp", 50000, 443), ip)
                self.assertTrue(blocked(r, d, ip, 47), ip)
        for ip in ("198.51.100.7", "127.0.0.1", "::1"):        # 모든 포트를 연 대역은 어떤 규칙에도 걸리지 않는다
            for a in r:
                self.assertFalse(_in_remote(next(x for x in a if x.startswith("remoteip="))[9:], ip), (ip, a))

    def test_soft_rules_and_order(self):
        r = self.rules()
        soft = [ag.isolate_soft(a) for a in r]
        first = soft.index(True)
        self.assertTrue(all(soft[first:]))                     # 수가 많은 프로토콜별 규칙은 뒤에 모여 있다
        hard = r[:first]
        self.assertLess(len(hard), 60)
        self.assertTrue(all(not any(x.startswith("protocol=") for x in a)
                            or any(x in ("protocol=tcp", "protocol=udp", "protocol=icmpv4") for x in a) for a in hard))
        self.assertFalse(ag.isolate_soft(["netsh", "x", "protocol=tcp", "remoteport=0-52"]))
        self.assertTrue(ag.isolate_soft(["netsh", "x", "protocol=47"]))
        self.assertTrue(ag.isolate_soft(["netsh", "x", "protocol=icmpv6:128,any"]))

    def test_link_local_dns_server_keeps_both_roles(self):
        """공유기가 fe80:: 주소로 DNS 를 내주는 경우: DNS 53번과 이웃 탐색·라우터 광고가 함께 남는다."""
        r = self.rules(dns=["fe80::1"])
        self.assertFalse(blocked(r, "out", "fe80::1", "udp", lport=50000, rport=53))
        self.assertFalse(blocked(r, "in", "fe80::1", "icmpv6", icmp=134))
        self.assertFalse(blocked(r, "out", "fe80::1", "icmpv6", icmp=135))
        self.assertFalse(blocked(r, "in", "fe80::1", "udp", lport=546, rport=547))
        self.assertTrue(blocked(r, "out", "fe80::1", "tcp", lport=50000, rport=445))
        self.assertTrue(blocked(r, "out", "fe80::2", "udp", lport=50000, rport=53))         # 다른 이웃은 DNS 도 안 됨
        self.assertFalse(blocked(r, "in", "fe80::2", "icmpv6", icmp=136))

    def test_dhcp_server_that_is_also_dns(self):
        r = self.rules(dns=[self.DHCP])
        self.assertFalse(blocked(r, "out", self.DHCP, "udp", lport=50000, rport=53))
        self.assertFalse(blocked(r, "out", self.DHCP, "udp", lport=68, rport=67))
        self.assertFalse(blocked(r, "in", self.DHCP, "udp", lport=68, rport=67))
        self.assertTrue(blocked(r, "out", self.DHCP, "udp", lport=50000, rport=67))
        self.assertTrue(blocked(r, "out", self.DHCP, "udp", lport=68, rport=161))

    def test_plan_and_state_roundtrip_with_dhcp(self):
        _, scoped = ag.isolation_plan([self.SOC4], 8787, [], [], None,
                                      [self.DHCP, "255.255.255.255", "0.0.0.0", "fe80::1", "x"])
        self.assertEqual([(str(n), pr, po, sd) for n, pr, po, sd in scoped if sd == "dhcp"],
                         [(self.DHCP + "/32", "udp", 67, "dhcp")])
        saved = json.loads(json.dumps([[str(n), pr, po, sd] for n, pr, po, sd in scoped]))
        self.assertEqual(ag.parse_scoped(saved), scoped)
        with self.assertRaises(ValueError):
            ag.parse_scoped([["192.0.2.1/32", "tcp", 445, "dhcp"]])
        # 리눅스 규칙에 섞여 들어가도 상대 67번만 여는 규칙이 될 뿐이다
        flat = [" ".join(a) for a in ag.build_isolate_argv("nft", [], scoped)]
        self.assertIn("nft add rule inet sels_isolate out ip daddr 192.0.2.1/32 udp dport 67 accept", flat)

    def test_dhcp_servers_parses_powershell_output(self):
        out = b"192.0.2.1\r\n255.255.255.255\r\n192.0.2.1\r\nfe80::1\r\nnot-an-ip\r\n10.0.0.1\r\n"
        with mock.patch.object(ag.os, "name", "nt"), mock.patch.object(ag, "_run_argv", return_value=proc(out=out)) as m:
            self.assertEqual(ag.dhcp_servers(), ["192.0.2.1", "10.0.0.1"])
        self.assertEqual(m.call_args.args[0][:4], ["powershell", "-NoProfile", "-NonInteractive", "-Command"])
        with mock.patch.object(ag.os, "name", "posix"), mock.patch.object(ag, "_run_argv") as m:
            self.assertEqual(ag.dhcp_servers(), [])
            m.assert_not_called()


class TestAgentWindowsIsolation(AgentBase):
    URL = "https://192.0.2.10:8787"

    def test_core_rules_fatal_protocol_rules_best_effort(self):
        self.agent.fw.name = "windows"
        calls = []

        def fake(argv):
            calls.append(list(argv))
            if argv[0] == "powershell":
                return proc(out=b"192.0.2.1\r\n")
            return proc(1 if any(x == "protocol=47" for x in argv) else 0, err=b"bad protocol")
        dhcp = mock.patch.object(ag, "dhcp_servers", return_value=["192.0.2.1"])
        with patched(fake), dhcp, self.assertLogs("sels-agent", "WARNING") as lg:
            ok, msg = self.agent.isolate(10)
            # 3차 점검: 번호별·ICMPv6 종류별 규칙은 명령 결과를 알린 뒤 뒤에서 이어서 넣는다. 끝나기를 기다려 확인한다.
            self.agent._iso_thread.join(10)
        self.assertTrue(ok, msg)                               # 번호별 규칙 일부가 실패해도 격리는 유지한다
        self.assertIn("이어서 넣는 중", msg)
        self.assertEqual(self.agent._iso_soft, {"pending": 0, "failed": 2})
        self.assertTrue(any("2건" in m for m in lg.output))
        self.assertIn(["192.0.2.1/32", "udp", 67, "dhcp"], self.agent.state.get("isolation")["scoped"])
        adds = [c for c in calls if c[0] == "netsh" and c[3] == "add"]
        self.assertFalse(blocked(adds, "out", "192.0.2.1", "udp", lport=68, rport=67))
        self.assertFalse(blocked(adds, "out", "192.0.2.10", "tcp", lport=50000, rport=8787))
        self.assertTrue(blocked(adds, "out", "192.0.2.10", 50))
        # 주소·TCP·UDP 차단이 실패하면 격리 전체를 되돌리고 실패로 알린다
        calls.clear()
        with patched(lambda argv: calls.append(list(argv)) or proc(1 if "protocol=udp" in argv else 0, err=b"x")), dhcp:
            ok, msg = self.agent.isolate(10)
        self.assertFalse(ok)
        self.assertEqual([c[3] for c in calls[-2:]], ["delete", "delete"])


# ====================================================================== 11번: journald
class TestJournaldSshd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def src(self, ids):
        return ag.JournaldSource(ag.Sink(), ag.State(os.path.join(self.tmp, "s.json")), ids)

    def test_sshd_also_follows_session_and_auth(self):
        a = self.src(["sshd", "sudo"]).argv()
        self.assertEqual(a[a.index("-t"):], ["-t", "sshd", "-t", "sudo", "-t", "sshd-auth", "-t", "sshd-session"])
        a = self.src(["sshd", "sshd-session"]).argv()
        self.assertEqual(a.count("sshd-session"), 1)           # 이미 적혀 있으면 겹치지 않는다
        self.assertIn("sshd-auth", a)

    def test_other_identifiers_are_unchanged(self):
        self.assertNotIn("sshd-session", self.src(["sudo", "su"]).argv())
        self.assertNotIn("-t", self.src(None).argv())


# ====================================================================== 12번: 풀 모드 서명
class TestPullSignatureFormat(AgentBase):
    EXTRA = {"mode": "pull", "listen": {"allow_from": ["192.0.2.10"]}}

    def headers(self, sig, body=b"{}", nonce=None):
        ts = int(time.time())
        nonce = nonce or ("n" * 20 + str(len(sig)))[:24]
        if sig == "good":
            sig = ag.sign_request(self.agent.secret, "SRV", ag.PULL_PATH, ts, nonce, body)
        return {"X-Agent-Id": self.agent.agent_id, "X-Timestamp": str(ts), "X-Nonce": nonce, "X-Signature": sig}

    def test_non_ascii_signature_is_a_normal_401(self):
        for bad in ("é" * 64, "가" * 64, "zz" * 32, "ab" * 31, "ab" * 33, "0x" + "a" * 62, " "):
            status, _, body = self.agent.pull_exchange("192.0.2.10", self.headers(bad), b"{}")   # 예외 없이
            self.assertEqual(status, 401, repr(bad))
            self.assertIn(json.loads(body)["error"], ("bad_signature", "auth"))
        status, _, body = self.agent.pull_exchange("192.0.2.10", self.headers("é" * 64), b"{}")
        self.assertEqual(json.loads(body)["error"], "bad_signature")

    def test_valid_signature_still_accepted(self):
        status, _, _ = self.agent.pull_exchange("192.0.2.10", self.headers("good", nonce="a" * 24), b"{}")
        self.assertEqual(status, 200)
        h = self.headers("good", nonce="b" * 24)
        h["X-Signature"] = "  " + h["X-Signature"].upper() + " "               # 대문자·공백은 예전처럼 받는다
        self.assertEqual(self.agent.pull_exchange("192.0.2.10", h, b"{}")[0], 200)
        h = self.headers("good", nonce="c" * 24)
        h["X-Signature"] = h["X-Signature"][:-1] + ("0" if h["X-Signature"][-1] != "0" else "1")
        self.assertEqual(self.agent.pull_exchange("192.0.2.10", h, b"{}")[0], 401)


if __name__ == "__main__":
    unittest.main()
