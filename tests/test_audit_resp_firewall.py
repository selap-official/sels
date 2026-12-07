"""점검 지적 수정 확인: 나가는 연결 차단(리눅스 백엔드), 컨테이너 전달 경로 차단, IPv6 /64 차단.

실제 방화벽 명령은 실행하지 않는다. 가짜 runner 가 argv 를 기록하고 방화벽 상태를 흉내 낸다.
python -m unittest tests/test_audit_resp_firewall.py
"""
import ipaddress
import os
import re
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels import firewall as fw  # noqa: E402
from sels.firewall import get_backend, validate_target, v6_prefix_target  # noqa: E402
from sels.responder import Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402

V4, V6, NET6 = "203.0.113.9", "2001:db8:1:2::5", "2001:db8:1:2::/64"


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


# ====================================================================== 대상 검증 (3번)
class TestTarget(unittest.TestCase):
    def test_single_and_v6_prefix(self):
        self.assertEqual(validate_target(" 203.0.113.5 "), "203.0.113.5")
        self.assertEqual(validate_target("2001:DB8:1:2::5/64"), NET6)
        self.assertEqual(validate_target("2001:db8:1:2::5/128"), V6)
        self.assertEqual(validate_target("2001:db8:1:2:3::/80"), "2001:db8:1:2:3::/80")
        self.assertEqual(v6_prefix_target(V6), NET6)
        self.assertEqual(v6_prefix_target(V4), V4)  # IPv4 는 넓히지 않는다

    def test_wide_or_v4_ranges_rejected(self):
        for bad in ("203.0.113.0/24", "203.0.113.9/32", "0.0.0.0/0", "2001:db8::/32", "2001:db8:1:2::/63", "::/0",
                    "2001:db8::/129", "::ffff:203.0.113.0/120", "2001:db8::/64; id", "2001:db8::/ 64", "2001:db8::/",
                    "2001:db8::/-1", "fe80::1%eth0/64", "2001:db8::/64/64", "/64", "x/64", None, 5):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_target(bad)

    def test_no_command_for_bad_target(self):
        for name in ("windows", "nftables", "iptables", "ufw", "firewalld"):
            r = FakeRunner(lambda a, i: (0, ""))
            b = get_backend(name, runner=r, which=which_all, block_outbound=True)
            r.calls.clear()
            for bad in ("203.0.113.0/24", "2001:db8::/48", "2001:db8::/64 -j ACCEPT"):
                with self.assertRaises(ValueError):
                    b.block(bad)
                with self.assertRaises(ValueError):
                    b.unblock(bad)
            self.assertEqual(r.calls, [], name)


# ====================================================================== nftables (1·2·3번)
class NftFake:
    """nft 의 테이블 상태를 흉내 낸다: 체인별 규칙 문자열, 집합별 원소."""

    def __init__(self, chains=None):
        self.chains = dict(chains or {})   # 체인 이름 -> 규칙 줄 목록
        self.sets = {}
        self.scripts = []

    def __call__(self, argv, inp):
        if argv[1:3] == ["list", "tables"]:
            return 0, ""
        if argv[1:3] == ["list", "chain"]:
            ch = argv[5]
            if ch not in self.chains:
                return 1, "Error: No such file or directory"
            return 0, f"table inet sels {{\n chain {ch} {{\n" + "\n".join(self.chains[ch]) + "\n }\n}"
        if argv[1:] == ["-f", "-"]:
            self.scripts.append(inp)
            cur = None
            for ln in inp.splitlines():
                t = ln.strip()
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
        if argv[1:3] == ["list", "set"]:
            if argv[5] not in self.sets:
                return 1, "Error: No such file or directory"
            e = sorted(self.sets[argv[5]])
            return 0, f"set {argv[5]} {{\n type x\n" + (f" elements = {{ {', '.join(e)} }}\n" if e else "") + "}"
        if argv[1:3] in (["add", "element"], ["delete", "element"]):
            if argv[5] not in self.sets:
                return 1, "Error: No such file or directory"
            elem = argv[7].split()[0]
            if argv[1] == "add":
                self.sets[argv[5]].add(elem)
            elif elem in self.sets[argv[5]]:
                self.sets[argv[5]].discard(elem)
            else:
                return 1, "Error: element does not exist"
            return 0, ""
        return 1, "?"


class TestNft(unittest.TestCase):
    def make(self, fake=None, **opts):
        fake = fake or NftFake()
        r = FakeRunner(fake)
        return get_backend("nftables", runner=r, which=which_all, **opts), r, fake

    def test_ruleset_has_input_forward_output(self):
        b, r, f = self.make()
        self.assertTrue(b.block(V4)[0])
        self.assertEqual(len(f.scripts), 1)
        s = f.scripts[0]
        for hook in ("hook input priority -10", "hook forward priority -10", "hook output priority -10"):
            self.assertIn(hook, s)
        # 들어오는 연결·컨테이너로 전달되는 연결은 출발지로, 나가는 연결은 목적지로 막는다
        self.assertEqual(f.chains["input"], ["ip saddr @blocked4 counter drop", "ip6 saddr @blocked6 counter drop",
                                             "ip6 saddr @blocked6net counter drop"])
        self.assertEqual(f.chains["forward"][:3], f.chains["input"])
        self.assertIn("ip daddr @blocked_out4 counter drop", f.chains["forward"])
        self.assertEqual(f.chains["output"], ["ip daddr @blocked_out4 counter drop",
                                              "ip6 daddr @blocked_out6 counter drop",
                                              "ip6 daddr @blocked_out6net counter drop"])
        self.assertIn("set blocked6net { type ipv6_addr; flags interval; auto-merge; }", s)
        self.assertTrue(b.forward)

    def test_inbound_only_by_default(self):
        b, r, f = self.make()
        b.block(V4)
        self.assertEqual(f.sets["blocked4"], {V4})
        self.assertEqual(f.sets["blocked_out4"], set())  # block_outbound 가 꺼져 있으면 나가는 쪽은 비어 있다

    def test_outbound_v4_v6_and_removal(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block(V6)[0])
        self.assertIn(["nft", "add", "element", "inet", "sels", "blocked_out4", "{", V4, "}"], r.calls)
        self.assertIn(["nft", "add", "element", "inet", "sels", "blocked_out6", "{", V6, "}"], r.calls)
        self.assertEqual((f.sets["blocked4"], f.sets["blocked_out4"]), ({V4}, {V4}))
        self.assertTrue(b.block(V4)[0])  # 멱등
        self.assertEqual(f.sets["blocked_out4"], {V4})
        # 해제: 설정이 꺼진 새 객체(재시작 뒤 설정 변경)여도 나가는 쪽까지 지운다
        b2, r2, _ = self.make(f)
        self.assertTrue(b2.unblock(V4)[0])
        self.assertEqual((f.sets["blocked4"], f.sets["blocked_out4"]), (set(), set()))
        self.assertIn(["nft", "delete", "element", "inet", "sels", "blocked_out4", "{", V4, "}"], r2.calls)
        n = len(r2.calls)
        self.assertTrue(b2.unblock(V4)[0])  # 이미 없음 → delete 안 함
        self.assertFalse(any(c[1] == "delete" for c in r2.calls[n:]))
        self.assertEqual(len(f.scripts), 1)

    def test_v6_prefix_uses_interval_set(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(NET6, timeout_s=600)[0])
        self.assertIn(["nft", "add", "element", "inet", "sels", "blocked6net", "{", NET6, "}"], r.calls)
        self.assertEqual((f.sets["blocked6net"], f.sets["blocked_out6net"], f.sets["blocked6"]), ({NET6}, {NET6}, set()))
        self.assertEqual(b.list_blocked(), {NET6})
        self.assertTrue(b.unblock(NET6)[0])
        self.assertEqual((f.sets["blocked6net"], f.sets["blocked_out6net"]), (set(), set()))

    def test_upgrade_in_place_adds_only_missing(self):
        """예전 버전이 만든 테이블(input 체인, 규칙 2개)을 지우지 않고 빠진 것만 채운다."""
        old = NftFake({"input": ["ip saddr @blocked4 counter packets 3 bytes 180 drop",
                                 "ip6 saddr @blocked6 counter packets 0 bytes 0 drop"]})
        old.sets = {"blocked4": {"198.51.100.7"}, "blocked6": set()}
        b, r, f = self.make(old)
        self.assertTrue(b.block(V4)[0])
        self.assertEqual(len(f.scripts), 1)
        s = f.scripts[0]
        self.assertNotIn("chain input", s)                      # 있는 체인은 다시 만들지 않는다
        self.assertIn("chain forward", s)
        self.assertIn("chain output", s)
        self.assertIn("add rule inet sels input ip6 saddr @blocked6net counter drop", s)
        self.assertEqual(len(f.chains["input"]), 3)             # 기존 2 + 빠졌던 1, 중복 없음
        self.assertEqual(f.sets["blocked4"], {"198.51.100.7", V4})
        b2, _, _ = self.make(f)
        b2.block("198.51.100.8")
        self.assertEqual(len(f.scripts), 1)                     # 다 있으면 아무것도 보내지 않는다

    def test_outbound_failure_is_reported(self):
        # 집합이 사라진 것만으로는 이제 실패하지 않는다 (다시 만들고 한 번 더 시도). 계속 실패하는 경우를 흉내 낸다.
        f = NftFake()
        inner = f.__call__

        def h(argv, i):
            if argv[1:3] == ["add", "element"] and argv[5] == "blocked_out4":
                return 1, "Error: Could not process rule: Operation not permitted"
            return inner(argv, i)
        b = get_backend("nftables", runner=FakeRunner(h), which=which_all, block_outbound=True)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("실패", msg)
        self.assertEqual(f.sets["blocked4"], set())  # 먼저 들어간 들어오는 쪽 차단은 되돌린다


# ====================================================================== iptables (1·2·3번)
class IptFake:
    def __init__(self, docker=("iptables",)):
        self.chains = {b: {"INPUT": [], "FORWARD": [], "OUTPUT": []} for b in ("iptables", "ip6tables")}
        for b in docker:
            self.chains[b]["DOCKER-USER"] = [["-j", "RETURN"]]

    def __call__(self, argv, _):
        b, rest = argv[0], argv[2:]
        assert argv[1] == "-w"
        ch = self.chains[b]
        if rest[:2] == ["-n", "-L"]:
            return (0, "") if rest[2] in ch else (1, "No chain/target/match by that name")
        if rest[0] == "-N":
            if rest[1] in ch:
                return 1, "Chain already exists"
            ch[rest[1]] = []
            return 0, ""
        if rest[0] == "-S":
            if rest[1] not in ch:
                return 1, "No chain"
            return 0, "\n".join(f"-A {rest[1]} " + " ".join(s) for s in ch[rest[1]])
        if rest[0] in ("-C", "-D", "-I"):
            chain = rest[1]
            if chain not in ch:
                return 1, "No chain/target/match by that name"
            spec = rest[3:] if rest[0] == "-I" else rest[2:]
            if rest[0] == "-C":
                return (0, "") if spec in ch[chain] else (1, "Bad rule")
            if rest[0] == "-I":
                assert rest[2] == "1"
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
    def make(self, fake=None, **opts):
        fake = fake or IptFake()
        r = FakeRunner(fake)
        return get_backend("iptables", runner=r, which=which_all, **opts), r, fake

    def test_forward_uses_docker_user_when_present(self):
        b, r, f = self.make()
        self.assertTrue(b.block(V4)[0])
        c4 = f.chains["iptables"]
        self.assertEqual(c4["INPUT"][0], ["-j", "SELS"])
        self.assertEqual(c4["DOCKER-USER"][0], ["-j", "SELS_FWD"])    # Docker 규칙보다 먼저
        self.assertEqual(c4["FORWARD"], [])
        self.assertEqual(c4["SELS"], [spec(V4)])
        self.assertEqual(c4["SELS_FWD"], [spec(V4)])
        self.assertNotIn("SELS_OUT", c4)                              # 나가는 쪽은 켰을 때만
        self.assertEqual(c4["OUTPUT"], [])
        self.assertTrue(b.block(V6)[0])
        c6 = f.chains["ip6tables"]
        self.assertEqual(c6["FORWARD"][0], ["-j", "SELS_FWD"])        # DOCKER-USER 가 없으면 FORWARD
        self.assertEqual(c6["SELS_FWD"], [spec(V6)])

    def test_outbound_and_clean_removal(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block(V4)[0])  # 멱등: 규칙이 늘지 않는다
        c4 = f.chains["iptables"]
        self.assertEqual(c4["OUTPUT"], [["-j", "SELS_OUT"]])
        self.assertEqual(c4["SELS_OUT"], [spec(V4, "-d")])
        self.assertEqual(sorted(map(str, c4["SELS_FWD"])), sorted(map(str, [spec(V4), spec(V4, "-d")])))
        self.assertIn(["iptables", "-w", "-I", "SELS_OUT", "1", "-d", V4, "-m", "comment", "--comment",
                       "sels", "-j", "DROP"], r.calls)
        self.assertEqual(c4["DOCKER-USER"].count(["-j", "SELS_FWD"]), 1)
        # 설정이 꺼진 새 객체로 해제해도 세 체인 모두에서 지워진다
        b2, r2, _ = self.make(f)
        self.assertTrue(b2.unblock(V4)[0])
        self.assertEqual((c4["SELS"], c4["SELS_FWD"], c4["SELS_OUT"]), ([], [], []))
        n = len(r2.calls)
        self.assertTrue(b2.unblock(V4)[0])
        self.assertFalse(any("-D" in c for c in r2.calls[n:]))

    def test_v6_prefix(self):
        b, r, f = self.make(block_outbound=True)
        self.assertTrue(b.block(NET6)[0])
        c6 = f.chains["ip6tables"]
        self.assertEqual(c6["SELS"], [spec(NET6)])
        self.assertEqual(c6["SELS_OUT"], [spec(NET6, "-d")])
        self.assertEqual(f.chains["iptables"]["SELS"] if "SELS" in f.chains["iptables"] else [], [])
        self.assertEqual(b.list_blocked(), {NET6})
        self.assertTrue(b.unblock(NET6)[0])
        self.assertEqual((c6["SELS"], c6["SELS_FWD"], c6["SELS_OUT"]), ([], [], []))

    def test_forward_failure_does_not_lose_inbound_block(self):
        f = IptFake(docker=())
        inner = f.__call__

        def h(argv, i):
            if argv[2:4] == ["-N", "SELS_FWD"]:
                return 1, "Permission denied"
            return inner(argv, i)
        r = FakeRunner(h)
        b = get_backend("iptables", runner=r, which=which_all)
        with self.assertLogs("sels.firewall", "WARNING") as lg:
            ok, _ = b.block(V4)
        self.assertTrue(ok)
        self.assertEqual(f.chains["iptables"]["SELS"], [spec(V4)])
        self.assertTrue(any("전달 경로" in m for m in lg.output))

    def test_outbound_failure_is_an_error(self):
        f = IptFake()
        inner = f.__call__

        def h(argv, i):
            if argv[2:4] == ["-N", "SELS_OUT"]:
                return 1, "Permission denied"
            return inner(argv, i)
        b = get_backend("iptables", runner=FakeRunner(h), which=which_all, block_outbound=True)
        ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("나가는 연결", msg)


# ====================================================================== ufw (1번)
class UfwFake:
    def __init__(self):
        self.rules = []  # ("in"|"out", 대상)

    def __call__(self, argv, _):
        if argv == ["ufw", "status"]:
            lines = ["Status: active", "", "To                         Action      From", "--                         ------      ----"]
            for d, t in self.rules:
                v6 = " (v6)" if ":" in t else ""
                if d == "in":
                    lines.append(f"Anywhere{v6}                   DENY        {t}                # sels")
                else:
                    lines.append(f"{t}                DENY OUT    Anywhere{v6}                   # sels")
            return 0, "\n".join(lines)
        if argv[1] in ("prepend", "insert"):
            rest = argv[2:] if argv[1] == "prepend" else argv[3:]
            if rest[:2] == ["deny", "from"] and rest[3:] == ["comment", "sels"]:
                self.rules.append(("in", rest[2]))
                return 0, "Rule added"
            if rest[:3] == ["deny", "out", "to"] and rest[4:] == ["comment", "sels"]:
                self.rules.append(("out", rest[3]))
                return 0, "Rule added"
            return 1, "ERROR: Invalid syntax"
        if argv[1] == "delete":
            key = ("in", argv[4]) if argv[2:4] == ["deny", "from"] else \
                  ("out", argv[5]) if argv[2:5] == ["deny", "out", "to"] else None
            if key in self.rules:
                self.rules.remove(key)
                return 0, "Rule deleted"
            return 1, "Could not delete non-existent rule"
        return 1, ""


class TestUfw(unittest.TestCase):
    def test_outbound_block_and_unblock(self):
        f = UfwFake()
        r = FakeRunner(f)
        b = get_backend("ufw", runner=r, which=which_no_docker, block_outbound=True)
        for t in (V4, V6, NET6):
            self.assertTrue(b.block(t)[0], t)
            self.assertTrue(b.block(t)[0], t)  # 멱등
        self.assertIn(["ufw", "prepend", "deny", "out", "to", V4, "comment", "sels"], r.calls)
        self.assertIn(["ufw", "prepend", "deny", "out", "to", NET6, "comment", "sels"], r.calls)
        self.assertEqual(sorted(f.rules), sorted([(d, t) for t in (V4, V6, NET6) for d in ("in", "out")]))
        self.assertEqual(b.list_blocked(), {V4, V6, NET6})
        # 설정이 꺼진 객체로 해제해도 나가는 쪽 규칙까지 지운다
        b2 = get_backend("ufw", runner=r, which=which_no_docker)
        for t in (V4, V6, NET6):
            self.assertTrue(b2.unblock(t)[0])
        self.assertEqual(f.rules, [])
        self.assertIn(["ufw", "delete", "deny", "out", "to", V4], r.calls)

    def test_inbound_only_without_option(self):
        f = UfwFake()
        b = get_backend("ufw", runner=FakeRunner(f), which=which_no_docker)
        b.block(V4)
        self.assertEqual(f.rules, [("in", V4)])

    def test_enabling_outbound_later_adds_missing_direction(self):
        f = UfwFake()
        r = FakeRunner(f)
        get_backend("ufw", runner=r, which=which_no_docker).block(V4)
        get_backend("ufw", runner=r, which=which_no_docker, block_outbound=True).block(V4)
        self.assertEqual(f.rules, [("in", V4), ("out", V4)])

    def test_warns_that_containers_are_not_covered(self):
        b = get_backend("ufw", runner=FakeRunner(UfwFake()), which=which_all)  # docker 가 보인다
        self.assertFalse(b.forward)
        with self.assertLogs("sels.firewall", "WARNING") as lg:
            b.block(V4)
            b.block("203.0.113.10")
        self.assertEqual(sum("컨테이너" in m for m in lg.output), 1)  # 한 번만


# ====================================================================== firewalld (1번)
class FwdFake:
    def __init__(self, direct_ok=True):
        self.rich = {"rt": set(), "perm": set()}
        self.direct = {"rt": set(), "perm": set()}
        self.direct_ok = direct_ok

    def __call__(self, argv, _):
        where = "perm" if "--permanent" in argv else "rt"
        if argv[-1] == "--state":
            return 0, "running"
        if "--direct" in argv:
            i = next(n for n, a in enumerate(argv) if a.endswith("-rule"))
            verb, rule = argv[i], tuple(argv[i + 1:])
            if verb == "--query-rule":
                return (0, "yes") if rule in self.direct[where] else (1, "no")
            if not self.direct_ok:
                return 1, "Error: COMMAND_FAILED"
            (self.direct[where].add if verb == "--add-rule" else self.direct[where].discard)(rule)
            return 0, "success"
        if argv[-1] == "--list-rich-rules":
            return 0, "\n".join(sorted(self.rich["rt"]))
        key, _, rule = argv[-1].partition("=")
        if key == "--query-rich-rule":
            return (0, "yes") if rule in self.rich[where] else (1, "no")
        (self.rich[where].add if key == "--add-rich-rule" else self.rich[where].discard)(rule)
        return 0, "success"


class TestFirewalld(unittest.TestCase):
    def test_outbound_direct_rules(self):
        f = FwdFake()
        r = FakeRunner(f)
        b = get_backend("firewalld", runner=r, which=which_no_docker, zone="public", block_outbound=True)
        self.assertTrue(b.block(V4)[0])
        self.assertTrue(b.block(NET6)[0])
        d4 = ("ipv4", "filter", "OUTPUT", "0", "-d", V4, "-j", "DROP")
        d6 = ("ipv6", "filter", "OUTPUT", "0", "-d", NET6, "-j", "DROP")
        self.assertEqual(f.direct["rt"], {d4, d6})
        self.assertEqual(f.direct["perm"], {d4, d6})   # 재부팅 뒤에도 남게 영구 설정에도
        self.assertIn(["firewall-cmd", "--direct", "--add-rule", *d4], r.calls)
        self.assertIn(["firewall-cmd", "--permanent", "--direct", "--add-rule", *d4], r.calls)
        self.assertIn(f'rule family="ipv6" source address="{NET6}" drop', f.rich["rt"])
        n = len(r.calls)
        self.assertTrue(b.block(V4)[0])  # 멱등
        self.assertFalse(any("--add-rule" in c or c[-1].startswith("--add-rich-rule") for c in r.calls[n:]))
        self.assertEqual(b.list_blocked(), {V4, NET6})
        b2 = get_backend("firewalld", runner=r, which=which_no_docker, zone="public")  # 설정이 꺼져도 해제는 양쪽
        self.assertTrue(b2.unblock(V4)[0])
        self.assertTrue(b2.unblock(NET6)[0])
        self.assertEqual((f.direct["rt"], f.direct["perm"], f.rich["rt"], f.rich["perm"]), (set(), set(), set(), set()))

    def test_no_direct_rule_without_option(self):
        f = FwdFake()
        r = FakeRunner(f)
        get_backend("firewalld", runner=r, which=which_no_docker).block(V4)
        self.assertEqual(f.direct["rt"], set())
        self.assertFalse(any("--add-rule" in c for c in r.calls))

    def test_outbound_failure_is_reported_not_hidden(self):
        f = FwdFake(direct_ok=False)
        b = get_backend("firewalld", runner=FakeRunner(f), which=which_no_docker, block_outbound=True)
        with self.assertLogs("sels.firewall", "WARNING") as lg:
            ok, msg = b.block(V4)
        self.assertFalse(ok)
        self.assertIn("나가는 연결", msg)
        self.assertTrue(any("나가는 연결" in m for m in lg.output))


# ====================================================================== Windows (3번: 대역 이름)
class TestWindowsPrefix(unittest.TestCase):
    def test_prefix_rule_name_roundtrip(self):
        rules = set()

        def h(argv, _):
            name = next((a[5:] for a in argv if a.startswith("name=")), "")
            if argv[3] == "show":
                if name == "all":
                    return 0, "\n".join(f"Rule Name: {n}" for n in rules)
                return (0, "x") if name in rules else (1, "No rules match")
            (rules.add if argv[3] == "add" else rules.discard)(name)
            return 0, "Ok."
        r = FakeRunner(h)
        b = get_backend("windows", runner=r, which=which_all, block_outbound=True)
        self.assertTrue(b.block(NET6)[0])
        adds = [c for c in r.calls if c[3] == "add"]
        self.assertEqual([c[6] for c in adds], ["dir=in", "dir=out"])
        self.assertEqual(adds[0][5], "name=SelS_Block_2001:db8:1:2::_64")
        self.assertIn(f"remoteip={NET6}", adds[0])
        self.assertEqual(b.list_blocked(), {NET6})
        self.assertTrue(b.unblock(NET6)[0])
        self.assertEqual(rules, set())


# ====================================================================== Responder (3번)
class RecordingFw:
    name, persistent, outbound, forward = "rec", True, False, False

    def __init__(self):
        self.blocked, self.calls = set(), []

    def block(self, t):
        self.calls.append(("block", t))
        self.blocked.add(validate_target(t))
        return True, "rec: 성공"

    def unblock(self, t):
        self.calls.append(("unblock", t))
        self.blocked.discard(validate_target(t))
        return True, "rec: 성공"


class TestResponderV6(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.storage = Storage(os.path.join(self.tmp.name, "t.db"))
        self.addCleanup(self.storage.db.close)

    def make(self, **ips):
        cfg = {"ips": {"mode": "manual", "backend": "dryrun", "protect_self": False, **ips}}
        r = Responder(cfg, self.storage)
        r.fw = RecordingFw()
        return r

    def test_v6_blocks_whole_64_and_v4_stays_single(self):
        r = self.make()
        ok, msg = r.block(V6, "t")
        self.assertTrue(ok, msg)
        self.assertEqual(r.fw.calls[-1], ("block", NET6))
        self.assertIn(NET6, msg)
        self.assertTrue(self.storage.is_blocked(NET6))
        # 같은 /64 의 다른 주소: 이미 차단 중 (방화벽을 다시 건드리지 않는다)
        n = len(r.fw.calls)
        ok, msg = r.block("2001:db8:1:2:ffff::9", "t")
        self.assertTrue(ok)
        self.assertIn("이미", msg)
        self.assertEqual(len(r.fw.calls), n)
        self.assertTrue(self.storage.is_blocked("2001:db8:1:2::77"))      # 화면 표시용 조회도 대역을 본다
        self.assertFalse(self.storage.is_blocked("2001:db8:1:3::77"))
        r.block(V4, "t")
        self.assertEqual(r.fw.calls[-1], ("block", V4))
        self.assertEqual({b["ip"] for b in self.storage.active_blocks()}, {NET6, V4})

    def test_ranges_can_never_be_requested_directly(self):
        r = self.make()
        for bad in ("203.0.113.0/24", "2001:db8::/32", "2001:db8:1:2::/64", "0.0.0.0/0", "::/0"):
            ok, _ = r.block(bad, "t")
            self.assertFalse(ok, bad)
        self.assertEqual(r.fw.calls, [])

    def test_whitelist_overlap_falls_back_to_single_address(self):
        r = self.make(whitelist=["2001:db8:1:2::1/128"])           # 같은 /64 안에 우리 쪽 주소가 있다
        ok, _ = r.block(V6, "t")
        self.assertTrue(ok)
        self.assertEqual(r.fw.calls[-1], ("block", V6))            # 대역이 아니라 주소 하나만
        ok, _ = r.block("2001:db8:1:2::1", "t")                    # 화이트리스트 주소 자체는 여전히 거부
        self.assertFalse(ok)
        r2 = self.make(whitelist=["2001:db8:9::/48"])              # 화이트리스트 대역 안의 주소도 거부
        self.assertFalse(r2.block("2001:db8:9:1::5", "t")[0])
        self.assertEqual(r2.fw.calls, [])

    def test_own_address_protected_from_prefix_block(self):
        r = self.make()
        r.whitelist.append(ipaddress.ip_network("2001:db8:1:2::aaaa/128"))  # protect_self 가 넣는 것과 같은 형태
        r.block(V6, "t")
        self.assertEqual(r.fw.calls[-1], ("block", V6))
        with self.assertRaises(ValueError):
            r.check_target(NET6)                                    # 에이전트로 보낼 대역 검사도 겹침을 거부
        self.assertEqual(r.check_target("2001:db8:7:7::/64"), "2001:db8:7:7::/64")
        with self.assertRaises(ValueError):
            r.check_target("2001:db8::/48")

    def test_option_off_keeps_single_address(self):
        r = self.make(ipv6_block_64=False)
        r.block(V6, "t")
        self.assertEqual(r.fw.calls[-1], ("block", V6))

    def test_unblock_by_prefix_or_member_address(self):
        r = self.make()
        r.block(V6, "t")
        ok, _ = r.unblock("2001:db8:1:2::1234")                     # 대역 안의 아무 주소로 해제해도 대역 차단이 풀린다
        self.assertTrue(ok)
        self.assertEqual(r.fw.calls[-1], ("unblock", NET6))
        self.assertFalse(self.storage.is_blocked(NET6))
        r.block(V6, "t")
        self.assertTrue(r.unblock(NET6)[0])
        self.assertEqual(self.storage.active_blocks(), [])
        self.assertFalse(r.unblock("2001:db8::/32")[0])             # 넓은 대역은 해제 요청도 형식 오류

    def test_expiry_unblocks_prefix(self):
        r = self.make()
        r.block(V6, "t", minutes=1)
        r.expire_once(now=__import__("time").time() + 120)
        self.assertEqual(r.fw.calls[-1], ("unblock", NET6))
        self.assertEqual(self.storage.active_blocks(), [])

    def test_remote_block_gets_the_same_target(self):
        r = self.make()
        sent = []
        r.remote_block = lambda ip, reason, mins: sent.append(ip) or 0
        r.block(V6, "t")
        self.assertEqual(sent, [NET6])


if __name__ == "__main__":
    unittest.main()
