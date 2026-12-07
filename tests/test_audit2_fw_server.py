"""2차 점검 지적 수정 확인 (서버 방화벽 백엔드, sels/firewall.py).

1 밖에서 테이블·체인이 지워진 뒤 복구   4 겹치는 IPv6 대역   7 뒤 단계 실패 시 되돌리기
8 콜론으로 끝나는 IPv6 주소 읽기        9 Windows 규칙 이름   10 ufw prepend 없는 경우

실제 방화벽 명령은 실행하지 않는다. 가짜 runner 가 argv 를 기록하고 방화벽 상태를 흉내 낸다.
python -m unittest tests/test_audit2_fw_server.py
"""
import ipaddress
import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels import firewall as fw  # noqa: E402
from sels.firewall import get_backend  # noqa: E402

V4, V4B, V6 = "203.0.113.9", "203.0.113.10", "2001:db8:1:2::5"
NET6, NET6B, SUB80 = "2001:db8:1:2::/64", "2001:db8:1:3::/64", "2001:db8:1:2:3::/80"


class FakeRunner:
    def __init__(self, handler):
        self.calls, self.handler = [], handler

    def __call__(self, argv, **kw):
        assert kw.get("shell") is False and kw.get("timeout") and isinstance(argv, list)
        assert all(isinstance(a, str) for a in argv)
        self.calls.append(list(argv))
        rc, out = self.handler(argv, (kw.get("input") or b"").decode())
        return SimpleNamespace(returncode=rc, stdout=out.encode(), stderr=b"")


def which_all(name):
    return f"/usr/sbin/{name}"


def which_no_docker(name):
    return None if name in ("docker", "dockerd", "podman") else f"/usr/sbin/{name}"


def bounds(t):
    n = ipaddress.ip_network(t, strict=False)
    return int(n.network_address), int(n.broadcast_address)


# ====================================================================== nftables
class Nft:
    """nft 흉내. interval 집합(이름이 net 으로 끝남)은 auto-merge 가 없는 것처럼, 겹치는 원소를 거부한다."""
    NOENT = "Error: Could not process rule: No such file or directory"

    def __init__(self):
        self.chains, self.sets, self.scripts = {}, {}, []

    def flush(self):
        """`nft flush ruleset` 을 누가 실행한 상황."""
        self.chains.clear()
        self.sets.clear()

    def add(self, name, elem):
        if name not in self.sets:
            return 1, self.NOENT
        e = elem.split()[0]
        if name.endswith("net"):
            lo, hi = bounds(e)
            for x in self.sets[name]:
                a, b = bounds(x)
                if x != e and not (hi < a or b < lo):
                    return 1, "Error: Could not process rule: File exists"
        self.sets[name].add(e)
        return 0, ""

    def delete(self, name, elem):
        if name not in self.sets or elem not in self.sets[name]:
            return 1, self.NOENT
        self.sets[name].discard(elem)
        return 0, ""

    def script(self, inp):
        self.scripts.append(inp)
        saved = {k: set(v) for k, v in self.sets.items()}
        cur = None
        for ln in inp.splitlines():
            t = ln.strip()
            m = re.match(r"(add|delete) element inet sels (\S+) \{ (.*) \}$", t)
            if m:
                for e in m.group(3).split(", "):
                    rc, out = (self.add if m.group(1) == "add" else self.delete)(m.group(2), e)
                    if rc:
                        self.sets = saved      # 한 묶음: 하나라도 실패하면 전부 없던 일
                        return rc, out
                continue
            m = re.match(r"set (\S+) \{", t)
            if m:
                self.sets.setdefault(m.group(1), set())
            elif re.match(r"chain (\S+) \{", t):
                cur = t.split()[1]
                self.chains.setdefault(cur, [])
            elif t == "}":
                cur = None
            elif t.startswith("add rule inet sels "):
                parts = t.split(" ", 5)
                self.chains[parts[4]].append(parts[5])
            elif cur and not t.startswith("type "):
                self.chains[cur].append(t)
        return 0, ""

    def __call__(self, argv, inp):
        if argv[1:3] == ["list", "tables"]:
            return 0, ""
        if argv[1:3] == ["list", "chain"]:
            if argv[5] not in self.chains:
                return 1, self.NOENT
            return 0, "table inet sels {\n chain %s {\n%s\n }\n}" % (argv[5], "\n".join(self.chains[argv[5]]))
        if argv[1:] == ["-f", "-"]:
            return self.script(inp)
        if argv[1:3] == ["list", "set"]:
            if argv[5] not in self.sets:
                return 1, self.NOENT
            e = sorted(self.sets[argv[5]])
            return 0, "table inet sels {\n set %s {\n type x\n%s }\n}" % (
                argv[5], " elements = { %s }\n" % ", ".join(e) if e else "")
        if argv[1:3] == ["add", "element"]:
            return self.add(argv[5], argv[7])
        if argv[1:3] == ["delete", "element"]:
            return self.delete(argv[5], argv[7])
        return 1, "?"


class NftBase(unittest.TestCase):
    def make(self, fake=None, handler=None, **opts):
        fake = fake or Nft()
        r = FakeRunner(handler or fake)
        return get_backend("nftables", runner=r, which=which_all, **opts), r, fake


class TestNftRecovery(NftBase):
    """1번: 준비 완료 표시가 한 번 켜지면 꺼지지 않아, 테이블이 지워진 뒤 모든 차단이 실패하던 문제."""

    def test_flush_ruleset_then_block_recovers_and_reapplies(self):
        b, r, f = self.make(block_outbound=True)
        hits = []
        b.on_reset = lambda: hits.append(1)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block(NET6)[0])
        f.flush()
        with self.assertLogs("sels.firewall", "WARNING"):
            ok, msg = b.block(V4B)
        self.assertTrue(ok, msg)
        self.assertEqual(len(f.scripts), 2)                                    # 테이블을 다시 만들었다
        self.assertEqual(sorted(f.chains), ["forward", "input", "output"])
        self.assertEqual(f.sets["blocked4"], {V4, V4B})                        # 앞서 건 차단도 다시 걸렸다
        self.assertEqual(f.sets["blocked_out4"], {V4, V4B})
        self.assertEqual((f.sets["blocked6net"], f.sets["blocked_out6net"]), ({NET6}, {NET6}))
        self.assertEqual(hits, [1])                                            # 호출하는 쪽에 알리는 함수도 불렸다

    def test_permanent_failure_still_fails_after_one_retry(self):
        f = Nft()

        def h(argv, inp):
            if argv[1:3] == ["add", "element"]:
                return 1, Nft.NOENT
            return f(argv, inp)
        b, r, _ = self.make(f, handler=h)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertEqual(len([c for c in r.calls if c[1:3] == ["add", "element"]]), 2)   # 한 번만 더 시도

    def test_periodic_check_restores_flushed_chain_rules(self):
        """체인은 남고 규칙만 지워진 경우(nft flush table): 명령은 성공하지만 아무것도 막지 않는다."""
        b, r, f = self.make()
        self.assertTrue(b.block(V4)[0])
        f.chains["input"].clear()
        self.assertTrue(b.block(V4B)[0])
        self.assertEqual(f.chains["input"], [])                                # 확인 주기 전에는 모른다
        with mock.patch.object(fw, "VERIFY_EVERY", 0):
            self.assertTrue(b.block(V4B)[0])
        self.assertEqual(len(f.chains["input"]), 3)                            # 빠진 규칙만 다시 넣는다
        f.chains["forward"].clear()
        self.assertTrue(b.verify())                                            # 호출하는 쪽이 주기적으로 불러도 된다
        self.assertEqual(len(f.chains["forward"]), 6)

    def test_unblock_after_flush_restores_the_other_blocks(self):
        b, r, f = self.make()
        b.block(V4)
        b.block(V4B)
        f.flush()
        with self.assertLogs("sels.firewall", "WARNING"):
            ok, _ = b.unblock(V4)
        self.assertTrue(ok)
        self.assertEqual(f.sets["blocked4"], {V4B})                            # 풀려던 것은 빼고 나머지를 다시 건다

    def test_timeout_is_carried_over_when_reapplied(self):
        b, r, f = self.make()
        b.block(V4, timeout_s=3600)
        f.flush()
        b.block(V4B)
        again = [c for c in r.calls if c[1:3] == ["add", "element"] and c[7].startswith(V4 + " ")]
        self.assertEqual(len(again), 2)
        self.assertRegex(again[1][7], r"^203\.0\.113\.9 timeout 3[0-9]{3}s$")   # 남은 시간으로 다시 건다


class TestNftOverlap(NftBase):
    """4번: 겹치는 IPv6 대역을 넣으면 차단이 실패하던 문제."""

    def test_sets_declare_auto_merge(self):
        b, r, f = self.make()
        s = b.ruleset()
        self.assertIn("set blocked6net { type ipv6_addr; flags interval; auto-merge; }", s)
        self.assertIn("set blocked_out6net { type ipv6_addr; flags interval; auto-merge; }", s)
        self.assertIn("set blocked6 { type ipv6_addr; flags timeout; }", s)     # 단일 주소 집합은 그대로

    def test_old_nft_without_auto_merge_still_gets_a_table(self):
        f = Nft()

        def h(argv, inp):
            if argv[1:] == ["-f", "-"] and "auto-merge" in inp:
                return 1, "Error: syntax error, unexpected string"
            return f(argv, inp)
        b, r, _ = self.make(f, handler=h)
        self.assertTrue(b.block(NET6)[0])
        self.assertNotIn("auto-merge", f.scripts[-1])
        self.assertIn("set blocked6net { type ipv6_addr; flags interval; }", f.scripts[-1])
        self.assertTrue(b.block(SUB80)[0])                                     # 겹침 정리는 표시와 관계없이 된다

    def test_narrower_prefix_inside_blocked_one_is_not_an_error(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(NET6)[0])
        n = len(r.calls)
        ok, msg = b.block(SUB80)                                               # 이미 막힌 대역 안의 더 좁은 대역
        self.assertTrue(ok, msg)
        self.assertFalse(any(c[1] in ("add", "-f") for c in r.calls[n:]))       # 넣을 것이 없다
        self.assertEqual(f.sets["blocked6net"], {NET6})
        # 넓은 쪽을 풀면, 따로 걸어 둔 좁은 쪽은 남는다
        self.assertTrue(b.unblock(NET6)[0])
        self.assertEqual((f.sets["blocked6net"], f.sets["blocked_out6net"]), ({SUB80}, {SUB80}))
        self.assertTrue(b.unblock(SUB80)[0])
        self.assertEqual((f.sets["blocked6net"], f.sets["blocked_out6net"]), (set(), set()))

    def test_wider_prefix_replaces_narrower_ones_in_one_transaction(self):
        b, r, f = self.make()
        self.assertTrue(b.block(SUB80)[0])
        self.assertTrue(b.block("2001:db8:1:2:4::/80")[0])
        ok, msg = b.block(NET6)
        self.assertTrue(ok, msg)
        self.assertEqual(f.sets["blocked6net"], {NET6})
        self.assertEqual(f.scripts[-1],
                         "delete element inet sels blocked6net { 2001:db8:1:2:3::/80, 2001:db8:1:2:4::/80 }\n"
                         "add element inet sels blocked6net { 2001:db8:1:2::/64 }\n")
        self.assertEqual(b.list_blocked(), {NET6})

    def test_file_exists_counts_only_when_really_covered(self):
        f = Nft()
        state = {"mode": "dup"}

        def h(argv, inp):
            if argv[1:3] == ["add", "element"]:
                if state["mode"] == "dup":
                    f.add(argv[5], argv[7])
                return 1, "Error: Could not process rule: File exists"
            return f(argv, inp)
        b, r, _ = self.make(f, handler=h)
        self.assertTrue(b.block(V4)[0])                                        # 들어가 있으면 성공으로 본다
        self.assertTrue(b.block(V6)[0])
        state["mode"] = "lie"                                                  # 오류만 나고 실제로는 들어가지 않은 경우
        self.assertFalse(b.block(V4B)[0])
        self.assertFalse(b.block(NET6)[0])
        self.assertEqual(f.sets["blocked6net"], set())

    def test_unblock_from_a_merged_element_keeps_the_rest(self):
        """auto-merge 가 이웃한 /64 둘을 /63 하나로 합쳐 보여 주는 경우."""
        b, r, f = self.make()
        b.ensure()
        f.sets["blocked6net"] = {"2001:db8:1:2::/63"}
        self.assertEqual(b.list_blocked(), set())                              # 무엇이 합쳐진 것인지 모르면 내놓지 않는다
        b._want = {NET6: None, NET6B: None}
        self.assertEqual(b.list_blocked(), {NET6, NET6B})
        ok, msg = b.unblock(NET6)
        self.assertTrue(ok, msg)
        self.assertEqual(f.sets["blocked6net"], {NET6B})
        # 기억이 없는 새 프로세스여도 요청한 대역만 풀린다
        f.sets["blocked6net"] = {"2001:db8:1:2::/63"}
        b2, _, _ = self.make(f)
        self.assertTrue(b2.unblock(NET6B)[0])
        self.assertEqual(f.sets["blocked6net"], {NET6})

    def test_range_element_is_understood(self):
        self.assertEqual(fw._elem_ranges("elements = { 2001:db8:1:2::-2001:db8:1:3:ffff:ffff:ffff:ffff,\n"
                                         " 2001:db8:9::/64 timeout 1h }")[0][:2], bounds("2001:db8:1:2::/63"))
        self.assertEqual(len(fw._elem_ranges("elements = { 2001:db8:9::/64, zz, 2001:db8::1 }")), 2)


class TestNftRollback(NftBase):
    """7번: 들어오는 쪽은 걸리고 나가는 쪽이 실패하면, 걸린 것을 되돌리고 실패를 알린다."""

    def failing_out(self, f):
        def h(argv, inp):
            if argv[1:3] == ["add", "element"] and argv[5].startswith("blocked_out"):
                return 1, "Error: Could not process rule: Operation not permitted"
            return f(argv, inp)
        return h

    def test_single_address(self):
        f = Nft()
        b, r, _ = self.make(f, handler=self.failing_out(f), block_outbound=True)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("되돌림", msg)
        self.assertEqual(f.sets["blocked4"], set())
        self.assertNotIn(V4, b._want)

    def test_prefix(self):
        f = Nft()
        b, r, _ = self.make(f, handler=self.failing_out(f), block_outbound=True)
        self.assertFalse(b.block(NET6)[0])
        self.assertEqual(f.sets["blocked6net"], set())

    def test_preexisting_inbound_block_is_kept(self):
        f = Nft()
        b0, _, _ = self.make(f)
        b0.block(V4)                                                           # 나가는 쪽 설정이 꺼져 있을 때 건 차단
        b, r, _ = self.make(f, handler=self.failing_out(f), block_outbound=True)
        self.assertFalse(b.block(V4)[0])
        self.assertEqual(f.sets["blocked4"], {V4})                             # 원래 있던 것은 지우지 않는다


# ====================================================================== iptables
class Ipt:
    def __init__(self, docker=("iptables",)):
        self.docker = docker
        self.chains = {}
        self.reset()

    def reset(self):
        """firewalld reload 처럼 규칙·체인이 모두 사라진 상황."""
        self.chains = {b: {"INPUT": [], "FORWARD": [], "OUTPUT": []} for b in ("iptables", "ip6tables")}
        for b in self.docker:
            self.chains[b]["DOCKER-USER"] = [["-j", "RETURN"]]

    def __call__(self, argv, _):
        b, rest = argv[0], argv[2:]
        assert argv[1] == "-w"
        ch = self.chains[b]
        missing = (1, "iptables: No chain/target/match by that name.")
        if rest[:2] == ["-n", "-L"]:
            return (0, "") if rest[2] in ch else missing
        if rest[0] == "-N":
            if rest[1] in ch:
                return 1, "Chain already exists"
            ch[rest[1]] = []
            return 0, ""
        if rest[0] == "-S":
            return (0, "\n".join(f"-A {rest[1]} " + " ".join(s) for s in ch[rest[1]])) if rest[1] in ch else missing
        if rest[0] in ("-C", "-D", "-I"):
            chain = rest[1]
            if chain not in ch:
                return missing
            spec = rest[3:] if rest[0] == "-I" else rest[2:]
            if rest[0] == "-C":
                return (0, "") if spec in ch[chain] else (1, "Bad rule")
            if rest[0] == "-I":
                ch[chain].insert(0, spec)
                return 0, ""
            if spec not in ch[chain]:
                return 1, "Bad rule"
            ch[chain].remove(spec)
            return 0, ""
        return 1, "?"


def spec(ip, flag="-s"):
    return [flag, ip, "-m", "comment", "--comment", "sels", "-j", "DROP"]


class TestIptables(unittest.TestCase):
    def make(self, fake=None, handler=None, **opts):
        fake = fake or Ipt()
        r = FakeRunner(handler or fake)
        return get_backend("iptables", runner=r, which=which_all, **opts), r, fake

    def test_chains_removed_by_reload_are_rebuilt_and_blocks_reapplied(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block(V6)[0])
        f.reset()
        with self.assertLogs("sels.firewall", "WARNING"):
            ok, msg = b.block(V4B)
        self.assertTrue(ok, msg)
        c4 = f.chains["iptables"]
        self.assertEqual(c4["INPUT"], [["-j", "SELS"]])
        self.assertEqual(c4["DOCKER-USER"][0], ["-j", "SELS_FWD"])
        self.assertEqual(sorted(map(str, c4["SELS"])), sorted(map(str, [spec(V4), spec(V4B)])))
        self.assertEqual(sorted(map(str, c4["SELS_OUT"])), sorted(map(str, [spec(V4, "-d"), spec(V4B, "-d")])))
        self.assertNotIn("SELS", f.chains["ip6tables"])                    # 다른 쪽(ip6tables)은 그쪽 차단 때 복구
        with self.assertLogs("sels.firewall", "WARNING"):
            self.assertTrue(b.block("2001:db8::7")[0])
        self.assertEqual(sorted(map(str, f.chains["ip6tables"]["SELS"])),
                         sorted(map(str, [spec(V6), spec("2001:db8::7")])))

    def test_periodic_check_restores_removed_jump(self):
        """INPUT 이 비워져 점프만 사라진 경우: 명령은 성공하지만 아무것도 막지 않는다."""
        b, r, f = self.make()
        b.block(V4)
        f.chains["iptables"]["INPUT"].clear()
        with mock.patch.object(fw, "VERIFY_EVERY", 0):
            self.assertTrue(b.block(V4B)[0])
        self.assertEqual(f.chains["iptables"]["INPUT"], [["-j", "SELS"]])
        f.chains["iptables"]["INPUT"].clear()
        self.assertTrue(b.verify())
        self.assertEqual(f.chains["iptables"]["INPUT"], [["-j", "SELS"]])

    def test_later_step_failure_rolls_back(self):
        f = Ipt()

        def h(argv, i):
            if argv[2:4] == ["-I", "SELS_OUT"]:
                return 1, "iptables: Permission denied"
            return f(argv, i)
        b, r, _ = self.make(f, handler=h, block_outbound=True)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("되돌림", msg)
        c4 = f.chains["iptables"]
        self.assertEqual((c4["SELS"], c4["SELS_FWD"], c4["SELS_OUT"]), ([], [], []))

    def test_rollback_keeps_rules_that_were_already_there(self):
        f = Ipt()
        b0, _, _ = self.make(f)
        b0.block(V4)

        def h(argv, i):
            if argv[2:4] == ["-I", "SELS_OUT"]:
                return 1, "iptables: Permission denied"
            return f(argv, i)
        b, r, _ = self.make(f, handler=h, block_outbound=True)
        self.assertFalse(b.block(V4)[0])
        c4 = f.chains["iptables"]
        self.assertEqual(c4["SELS"], [spec(V4)])
        self.assertEqual(c4["SELS_FWD"], [spec(V4)])                       # 새로 넣었던 -d 규칙만 되돌린다


# ====================================================================== Windows
class Win:
    """netsh 흉내: 규칙 (이름, 방향) 목록. 이름으로 지우면 그 이름의 규칙이 모두 지워진다."""

    def __init__(self, fail_dir=None):
        self.rules, self.fail_dir = [], fail_dir

    def __call__(self, argv, _):
        name = next((a[5:] for a in argv if a.startswith("name=")), "")
        if argv[3] == "show":
            if name == "all":
                return 0, "\n".join(f"Rule Name: {n}" for n, _ in self.rules)
            return (0, "x") if any(n == name for n, _ in self.rules) else (1, "No rules match the specified criteria.")
        if argv[3] == "add":
            d = next(a[4:] for a in argv if a.startswith("dir="))
            if d == self.fail_dir:
                return 1, "The requested operation requires elevation."
            self.rules.append((name, d))
            return 0, "Ok."
        if argv[3] == "delete":
            if not any(n == name for n, _ in self.rules):
                return 1, "No rules match the specified criteria."
            self.rules = [(n, d) for n, d in self.rules if n != name]
            return 0, "Deleted"
        return 1, "?"


class TestWindows(unittest.TestCase):
    IN, OUT = "SelS_Block_" + V4, "SelS_Block_Out_" + V4

    def make(self, w, **opts):
        r = FakeRunner(w)
        return get_backend("windows", runner=r, which=which_all, **opts), r

    def test_enabling_outbound_later_adds_the_missing_rule(self):
        """9번: 두 방향이 같은 이름이면 '이미 있음'으로 보고 나가는 쪽 규칙을 영영 만들지 않았다."""
        w = Win()
        b, r = self.make(w)
        self.assertTrue(b.block(V4)[0])
        self.assertEqual(w.rules, [(self.IN, "in")])
        b2, r2 = self.make(w, block_outbound=True)                             # 나중에 block_outbound 를 켬
        self.assertTrue(b2.block(V4)[0])
        self.assertEqual(w.rules, [(self.IN, "in"), (self.OUT, "out")])
        self.assertEqual([c for c in r2.calls if c[3] == "add"],
                         [["netsh", "advfirewall", "firewall", "add", "rule", "name=" + self.OUT, "dir=out",
                           "action=block", "remoteip=" + V4, "enable=yes"]])
        self.assertEqual(b2.list_blocked(), {V4})                              # 목록에는 한 번만 나온다
        self.assertTrue(b.unblock(V4)[0])                                      # 설정이 꺼진 객체로 풀어도 양쪽 모두
        self.assertEqual(w.rules, [])

    def test_rules_made_under_the_old_single_name_still_work(self):
        w = Win()
        w.rules = [(self.IN, "in"), (self.IN, "out")]                          # 예전 버전: 두 방향이 같은 이름
        b, r = self.make(w, block_outbound=True)
        self.assertEqual(b.list_blocked(), {V4})
        self.assertTrue(b.block(V4)[0])                                        # 나가는 쪽을 새 이름으로 한 번 더 (겹쳐도 무해)
        self.assertEqual(w.rules.count((self.IN, "in")), 1)
        self.assertTrue(b.unblock(V4)[0])
        self.assertEqual(w.rules, [])                                          # 예전 이름·새 이름 모두 지워진다
        self.assertTrue(b.unblock(V4)[0])

    def test_prefix_names(self):
        w = Win()
        b, r = self.make(w, block_outbound=True)
        self.assertTrue(b.block(NET6)[0])
        self.assertEqual([n for n, _ in w.rules], ["SelS_Block_2001:db8:1:2::_64", "SelS_Block_Out_2001:db8:1:2::_64"])
        self.assertEqual(b.list_blocked(), {NET6})

    def test_outbound_failure_rolls_back_inbound(self):
        w = Win(fail_dir="out")
        b, r = self.make(w, block_outbound=True)
        self.assertFalse(b.block(V4)[0])
        self.assertEqual(w.rules, [])
        self.assertIn(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + self.IN], r.calls)

    def test_rollback_keeps_preexisting_inbound(self):
        w = Win()
        self.make(w)[0].block(V4)
        w.fail_dir = "out"
        b, r = self.make(w, block_outbound=True)
        self.assertFalse(b.block(V4)[0])
        self.assertEqual(w.rules, [(self.IN, "in")])


# ====================================================================== ufw
class Ufw:
    """ufw 흉내. prepend 지원 여부를 고를 수 있고, 옛 ufw 의 insert 위치 규칙을 따른다
    (IPv4 규칙이 앞, IPv6 규칙이 뒤. 번호는 1부터, 있는 규칙 번호만 쓸 수 있다)."""

    def __init__(self, prepend=True, rules=()):
        self.prepend, self.rules = prepend, list(rules)   # (방향, 대상, sels 표시 여부)

    def _sorted(self):
        return [r for r in self.rules if ":" not in r[1]] + [r for r in self.rules if ":" in r[1]]

    def status(self, numbered):
        lines = ["Status: active", "", "     To                         Action      From",
                 "     --                         ------      ----"]
        for i, (d, t, mine) in enumerate(self._sorted(), 1):
            v6 = " (v6)" if ":" in t else ""
            tag = "                # sels" if mine else ""
            num = f"[{i:2d}] " if numbered else ""
            if d == "in":
                lines.append(f"{num}Anywhere{v6}              DENY{' IN' if numbered else ''}     {t}{tag}")
            elif d == "out":
                lines.append(f"{num}{t}                 DENY OUT    Anywhere{v6}{tag}")
            else:
                lines.append(f"{num}22/tcp{v6}                ALLOW{' IN' if numbered else ''}    Anywhere{v6}")
        return 0, "\n".join(lines)

    @staticmethod
    def parse(rest):
        if rest[:2] == ["deny", "from"] and rest[3:] == ["comment", "sels"]:
            return ("in", rest[2], True)
        if rest[:3] == ["deny", "out", "to"] and rest[4:] == ["comment", "sels"]:
            return ("out", rest[3], True)
        return None

    def __call__(self, argv, _):
        if argv == ["ufw", "status"]:
            return self.status(False)
        if argv == ["ufw", "status", "numbered"]:
            return self.status(True)
        if argv[1] == "prepend":
            rule = self.parse(argv[2:])
            if not self.prepend or not rule:
                return 1, "ERROR: Invalid syntax"
            self.rules.insert(0, rule)
            return 0, "Rule inserted"
        if argv[1] == "insert":
            rule, pos = self.parse(argv[3:]), int(argv[2])
            if not rule:
                return 1, "ERROR: Invalid syntax"
            order = self._sorted()
            v6 = ":" in rule[1]
            n4 = len([r for r in order if ":" not in r[1]])
            ok = (n4 < pos <= len(order)) if v6 else (1 <= pos <= n4)
            if not ok:
                return 1, "ERROR: Invalid position '%d'" % pos
            self.rules.insert(self.rules.index(order[pos - 1]), rule)
            return 0, "Rule inserted"
        if argv[1] == "deny":
            rule = self.parse(argv[1:])
            if not rule:
                return 1, "ERROR: Invalid syntax"
            self.rules.append(rule)
            return 0, "Rule added"
        if argv[1] == "delete":
            key = ("in", argv[4], True) if argv[2:4] == ["deny", "from"] else \
                  ("out", argv[5], True) if argv[2:5] == ["deny", "out", "to"] else None
            if key in self.rules:
                self.rules.remove(key)
                return 0, "Rule deleted"
            return 1, "Could not delete non-existent rule"
        return 1, ""


class TestUfwFallback(unittest.TestCase):
    """10번: prepend 가 없는 옛 ufw 에서 IPv6 와 빈 규칙 목록을 처리하지 못하던 문제."""

    def make(self, u, **opts):
        r = FakeRunner(u)
        return get_backend("ufw", runner=r, which=which_no_docker, **opts), r

    def test_v4_uses_insert_1_when_rules_exist(self):
        u = Ufw(prepend=False, rules=[("allow", "22", False)])
        b, r = self.make(u)
        self.assertTrue(b.block(V4)[0])
        self.assertIn(["ufw", "insert", "1", "deny", "from", V4, "comment", "sels"], r.calls)
        self.assertEqual(u.rules[0], ("in", V4, True))                         # 허용 규칙보다 앞
        self.assertEqual(b.list_blocked(), {V4})

    def test_empty_ruleset_falls_back_to_plain_deny(self):
        u = Ufw(prepend=False)
        b, r = self.make(u, block_outbound=True)
        with self.assertLogs("sels.firewall", "WARNING") as lg:
            ok, msg = b.block(V4)
        self.assertTrue(ok, msg)
        self.assertIn(["ufw", "deny", "from", V4, "comment", "sels"], r.calls)   # insert 1 이 위치 오류 → 덧붙이기
        self.assertEqual(set(u.rules), {("in", V4, True), ("out", V4, True)})
        self.assertEqual(sum("맨 뒤" in m for m in lg.output), 1)

    def test_v6_inserts_at_first_v6_rule(self):
        u = Ufw(prepend=False, rules=[("allow", "22", False), ("allow", "0.0.0.1", False), ("allow", "::22", False)])
        b, r = self.make(u)
        self.assertTrue(b.block(V6)[0])
        self.assertIn(["ufw", "insert", "3", "deny", "from", V6, "comment", "sels"], r.calls)
        self.assertNotIn(["ufw", "insert", "1", "deny", "from", V6, "comment", "sels"], r.calls)
        v6 = [x for x in u.rules if ":" in x[1]]
        self.assertEqual(v6[0], ("in", V6, True))                              # IPv6 규칙 가운데 맨 앞
        self.assertTrue(b.block(NET6)[0])
        self.assertEqual(b.list_blocked(), {V6, NET6})

    def test_v6_without_v6_rules_falls_back_to_plain_deny(self):
        u = Ufw(prepend=False, rules=[("allow", "22", False)])
        b, r = self.make(u)
        self.assertTrue(b.block(V6)[0])
        self.assertFalse(any(c[1] == "insert" for c in r.calls))               # 끼워 넣을 자리가 없다
        self.assertIn(["ufw", "deny", "from", V6, "comment", "sels"], r.calls)
        self.assertTrue(b.unblock(V6)[0])
        self.assertEqual(u.rules, [("allow", "22", False)])

    def test_prepend_is_still_preferred(self):
        u = Ufw(prepend=True, rules=[("allow", "22", False)])
        b, r = self.make(u)
        self.assertTrue(b.block(V6)[0])
        self.assertEqual([c[1] for c in r.calls if c[1] in ("prepend", "insert", "deny")], ["prepend"])

    def test_outbound_failure_rolls_back_inbound(self):
        """7번 (ufw)."""
        u = Ufw()

        def h(argv, i):
            if "out" in argv and argv[1] != "delete":
                return 1, "ERROR: problem running"
            return u(argv, i)
        r = FakeRunner(h)
        b = get_backend("ufw", runner=r, which=which_no_docker, block_outbound=True)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("되돌림", msg)
        self.assertEqual(u.rules, [])
        self.assertIn(["ufw", "delete", "deny", "from", V4], r.calls)


# ====================================================================== firewalld
class Fwd:
    def __init__(self, direct_ok=True, perm_ok=True):
        self.rich = {"rt": set(), "perm": set()}
        self.direct = {"rt": set(), "perm": set()}
        self.direct_ok, self.perm_ok = direct_ok, perm_ok

    def __call__(self, argv, _):
        where = "perm" if "--permanent" in argv else "rt"
        if argv[-1] == "--state":
            return 0, "running"
        if "--direct" in argv:
            i = next(n for n, a in enumerate(argv) if a.endswith("-rule"))
            verb, rule = argv[i], tuple(argv[i + 1:])
            if verb == "--query-rule":
                return (0, "yes") if rule in self.direct[where] else (1, "no")
            if verb == "--add-rule" and not (self.direct_ok and (self.perm_ok or where == "rt")):
                return 1, "Error: COMMAND_FAILED"
            (self.direct[where].add if verb == "--add-rule" else self.direct[where].discard)(rule)
            return 0, "success"
        key, _, rule = argv[-1].partition("=")
        if key == "--query-rich-rule":
            return (0, "yes") if rule in self.rich[where] else (1, "no")
        (self.rich[where].add if key == "--add-rich-rule" else self.rich[where].discard)(rule)
        return 0, "success"


class TestFirewalldRollback(unittest.TestCase):
    """7번 (firewalld)."""
    RICH = f'rule family="ipv4" source address="{V4}" drop'

    def make(self, f, **opts):
        r = FakeRunner(f)
        return get_backend("firewalld", runner=r, which=which_no_docker, **opts), r

    def test_outbound_failure_removes_the_new_rich_rule(self):
        f = Fwd(direct_ok=False)
        b, r = self.make(f, block_outbound=True)
        with self.assertLogs("sels.firewall", "WARNING"):
            ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("되돌림", msg)
        self.assertEqual((f.rich["rt"], f.rich["perm"], f.direct["rt"], f.direct["perm"]), (set(), set(), set(), set()))

    def test_half_applied_direct_rule_is_removed_too(self):
        f = Fwd(perm_ok=False)                                                 # 런타임은 되고 영구 설정에서 실패
        b, r = self.make(f, block_outbound=True)
        with self.assertLogs("sels.firewall", "WARNING"):
            self.assertFalse(b.block(V4)[0])
        self.assertEqual((f.rich["rt"], f.rich["perm"], f.direct["rt"], f.direct["perm"]), (set(), set(), set(), set()))

    def test_preexisting_inbound_block_is_kept(self):
        f = Fwd(direct_ok=False)
        self.make(f)[0].block(V4)
        b, r = self.make(f, block_outbound=True)
        with self.assertLogs("sels.firewall", "WARNING"):
            ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("그대로", msg)
        self.assertEqual((f.rich["rt"], f.rich["perm"]), ({self.RICH}, {self.RICH}))


# ====================================================================== 8번: 주소 읽기
class TestIpsIn(unittest.TestCase):
    def test_addresses_ending_or_starting_with_colons_survive(self):
        self.assertEqual(fw._ips_in("2001:db8:1:2::"), {"2001:db8:1:2::"})
        self.assertEqual(fw._ips_in("::2"), {"::2"})
        self.assertEqual(fw._ips_in("2001:db8:1:2::/64"), {"2001:db8:1:2::/64"})
        self.assertEqual(fw._ips_in("2001:db8:1:2::/128"), {"2001:db8:1:2::"})
        self.assertEqual(fw._ips_in("Anywhere (v6)   DENY   2001:db8:1:2::   # x"), {"2001:db8:1:2::"})

    def test_trailing_punctuation_is_still_removed(self):
        self.assertEqual(fw._ips_in("from 203.0.113.9."), {"203.0.113.9"})
        self.assertEqual(fw._ips_in("address: 203.0.113.9:"), {"203.0.113.9"})
        self.assertEqual(fw._ips_in("src 2001:db8::7. next"), {"2001:db8::7"})
        self.assertEqual(fw._ips_in("203.0.113.9/32, 2001:db8::7/128"), {"203.0.113.9", "2001:db8::7"})

    def test_everything_is_validated(self):
        self.assertEqual(fw._ips_in("12:34:56 999.1.1.1 2001:db8::/48 203.0.113.0/24 dead:beef"), set())
        for tok in fw._ips_in("x 2001:DB8::0001 y ::ffff:198.51.100.1 z"):
            ipaddress.ip_address(tok)

    def test_list_blocked_keeps_such_addresses(self):
        """iptables -S 출력에 `-s 2001:db8:1:2::/128` 로 나오는 차단이 목록에서 빠지지 않는다."""
        def h(argv, _):
            if argv[0] == "ip6tables" and argv[2:] == ["-S", "SELS"]:
                return 0, "-N SELS\n-A SELS -s 2001:db8:1:2::/128 -m comment --comment sels -j DROP\n" \
                          "-A SELS -s ::2/128 -m comment --comment sels -j DROP"
            return 1, ""
        b = get_backend("iptables", runner=FakeRunner(h), which=which_all)
        self.assertEqual(b.list_blocked(), {"2001:db8:1:2::", "::2"})


if __name__ == "__main__":
    unittest.main()
