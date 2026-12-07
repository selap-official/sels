"""방화벽 백엔드 테스트: 실제 명령은 실행하지 않고 가짜 runner 로 argv 를 기록/검증한다."""
import os
import sys
import unittest
from unittest import mock
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels import firewall as fw  # noqa: E402
from sels.firewall import get_backend, validate_ip  # noqa: E402

BAD = ["1.2.3.4; rm -rf /", "1.2.3.4 && reboot", "$(id)", "`id`", "1.2.3.4/24", "fe80::1%eth0",
       "-j ACCEPT", "1.2.3.4\n5.6.7.8", "", "999.1.1.1", "name=x", "1.2.3.4\"", None, 1234]


def res(rc=0, out=""):
    return SimpleNamespace(returncode=rc, stdout=out.encode(), stderr=b"")


class FakeRunner:
    """handler(argv, input) -> (rc, out). 모든 호출과 키워드를 기록한다."""

    def __init__(self, handler=None):
        self.calls, self.kw = [], []
        self.handler = handler or (lambda argv, inp: (0, ""))

    def __call__(self, argv, **kw):
        assert kw.get("shell") is False, "shell=False 여야 함"
        assert kw.get("timeout"), "timeout 필요"
        assert isinstance(argv, list)
        self.calls.append(list(argv))
        self.kw.append(kw)
        rc, out = self.handler(argv, (kw.get("input") or b"").decode())
        return res(rc, out)


def which_all(name):
    return f"/usr/sbin/{name}"


class TestValidate(unittest.TestCase):
    def test_validate(self):
        self.assertEqual(validate_ip(" 203.0.113.5 "), "203.0.113.5")
        self.assertEqual(validate_ip("2001:DB8::0001"), "2001:db8::1")
        self.assertEqual(validate_ip("::ffff:198.51.100.1"), "198.51.100.1")
        for b in BAD:
            with self.assertRaises(ValueError, msg=repr(b)):
                validate_ip(b)

    def test_injection_rejected_before_any_command(self):
        for name in ("windows", "nftables", "iptables", "ufw", "firewalld", "dryrun"):
            r = FakeRunner()
            b = get_backend(name, runner=r, which=which_all)
            r.calls.clear()
            for bad in BAD:
                with self.assertRaises(ValueError):
                    b.block(bad)
                with self.assertRaises(ValueError):
                    b.unblock(bad)
            self.assertEqual(r.calls, [], name)
            ok, failed = b.restore(["1.2.3.4;id"])
            self.assertEqual((ok, len(failed)), (0, 1))


class TestWindows(unittest.TestCase):
    def test_block_unblock(self):
        rules = set()

        def h(argv, _):
            name = next((a[5:] for a in argv if a.startswith("name=")), "")
            if argv[3] == "show":
                if name == "all":
                    return 0, "\n".join(f"규칙 이름: {n}" for n in rules)
                return (0, "x") if name in rules else (1, "규칙이 없습니다")
            if argv[3] == "add":
                rules.add(name)
            if argv[3] == "delete":
                rules.discard(name)
            return 0, "확인."
        r = FakeRunner(h)
        b = get_backend("windows", runner=r, which=which_all, block_outbound=True)
        self.assertTrue(b.persistent)
        ok, _ = b.block("203.0.113.9")
        self.assertTrue(ok)
        adds = [c for c in r.calls if c[3] == "add"]
        self.assertEqual(adds[0], ["netsh", "advfirewall", "firewall", "add", "rule", "name=SelS_Block_203.0.113.9",
                                   "dir=in", "action=block", "remoteip=203.0.113.9", "enable=yes"])
        self.assertEqual(adds[1][6], "dir=out")
        n = len(r.calls)
        ok, msg = b.block("203.0.113.9")  # 멱등
        self.assertTrue(ok)
        # 들어오는 쪽·나가는 쪽 규칙 이름이 달라져 확인(show)이 방향마다 한 번씩 나간다. 추가(add)는 없어야 한다.
        self.assertEqual([c[3] for c in r.calls[n:]], ["show", "show"])
        self.assertEqual(b.list_blocked(), {"203.0.113.9"})
        self.assertTrue(b.unblock("203.0.113.9")[0])
        self.assertIn(["netsh", "advfirewall", "firewall", "delete", "rule", "name=SelS_Block_203.0.113.9"], r.calls)
        n = len(r.calls)
        self.assertTrue(b.unblock("203.0.113.9")[0])
        self.assertEqual([c[3] for c in r.calls[n:]], ["show", "show"])

    def test_failure_message(self):
        b = get_backend("windows", runner=FakeRunner(lambda a, i: (1, "요청한 작업을 수행하려면 권한 상승이 필요합니다.")),
                        which=which_all)
        ok, msg = b.block("203.0.113.9")
        self.assertFalse(ok)
        self.assertIn("권한", msg)


class TestNft(unittest.TestCase):
    def make(self):
        st = {"chain": False, "scripts": [], "elems": {"blocked4": set(), "blocked6": set()}}

        def h(argv, inp):
            if argv[1:3] == ["list", "tables"]:
                return 0, ""
            if argv[1:3] == ["list", "chain"]:
                # 실제 nft 처럼 체인의 규칙을 보여 준다 (빠진 규칙이 있는지 확인하는 데 쓰인다)
                return (0, st["scripts"][-1]) if st["chain"] else (1, "No such file or directory")
            if argv[1:] == ["-f", "-"]:
                st["scripts"].append(inp)
                st["chain"] = True
                return 0, ""
            if argv[1:3] == ["list", "set"]:
                e = st["elems"][argv[5]]
                body = ", ".join(sorted(e))
                return 0, f"table inet sels {{\n set {argv[5]} {{\n type ipv4_addr\n flags timeout\n" \
                          f" elements = {{ {body} }}\n }}\n}}" if e else "table inet sels { }"
            if argv[1:3] in (["add", "element"], ["delete", "element"]):
                ip = argv[7].split()[0]
                (st["elems"][argv[5]].add if argv[1] == "add" else st["elems"][argv[5]].discard)(ip)
                return 0, ""
            return 1, "?"
        return FakeRunner(h), st

    def test_idempotent_table_and_elements(self):
        r, st = self.make()
        b = get_backend("nftables", runner=r, which=which_all)
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertTrue(b.block("2001:db8::9", timeout_s=3600)[0])
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertEqual(len(st["scripts"]), 1)  # 테이블은 한 번만 생성
        script = st["scripts"][0]
        for s in ("table inet sels", "set blocked4", "set blocked6", "type ipv6_addr",
                  "hook input priority -10", "ip saddr @blocked4", "ip6 saddr @blocked6", "drop"):
            self.assertIn(s, script)
        self.assertIn(["nft", "add", "element", "inet", "sels", "blocked4", "{", "203.0.113.9", "}"], r.calls)
        self.assertIn(["nft", "add", "element", "inet", "sels", "blocked6", "{", "2001:db8::9 timeout 3600s", "}"],
                      r.calls)
        # 새 객체(재시작)여도 체인이 있으면 다시 만들지 않음
        b2 = get_backend("nftables", runner=r, which=which_all)
        b2.block("198.51.100.1")
        self.assertEqual(len(st["scripts"]), 1)
        self.assertEqual(b2.list_blocked(), {"203.0.113.9", "2001:db8::9", "198.51.100.1"})
        self.assertTrue(b2.unblock("203.0.113.9")[0])
        self.assertIn(["nft", "delete", "element", "inet", "sels", "blocked4", "{", "203.0.113.9", "}"], r.calls)
        n = len(r.calls)
        self.assertTrue(b2.unblock("203.0.113.9")[0])  # 이미 없음 → delete 안 함
        self.assertFalse(any(c[1] == "delete" for c in r.calls[n:]))
        self.assertFalse(b2.persistent)

    def test_restore(self):
        r, st = self.make()
        b = get_backend("nftables", runner=r, which=which_all)
        ok, failed = b.restore(["203.0.113.1", "2001:db8::1", "bad ip"])
        self.assertEqual((ok, len(failed)), (2, 1))
        self.assertEqual(b.list_blocked(), {"203.0.113.1", "2001:db8::1"})


class TestIptables(unittest.TestCase):
    def make(self):
        st = {"chains": {"iptables": False, "ip6tables": False}, "jump": {"iptables": 0, "ip6tables": 0},
              "rules": {"iptables": [], "ip6tables": []}}

        def h(argv, _):
            b, rest = argv[0], argv[2:]  # argv[1] == -w
            spec = rest[2:] if rest[0] in ("-C", "-D") else rest[3:]
            if rest[:3] == ["-n", "-L", "SELS"]:
                return (0, "") if st["chains"][b] else (1, "No chain")
            if rest == ["-N", "SELS"]:
                st["chains"][b] = True
                return 0, ""
            if rest == ["-C", "INPUT", "-j", "SELS"]:
                return (0, "") if st["jump"][b] else (1, "")
            if rest == ["-I", "INPUT", "1", "-j", "SELS"]:
                st["jump"][b] += 1
                return 0, ""
            if rest[:2] == ["-C", "SELS"]:
                return (0, "") if spec in st["rules"][b] else (1, "")
            if rest[:3] == ["-I", "SELS", "1"]:
                st["rules"][b].insert(0, spec)
                return 0, ""
            if rest[:2] == ["-D", "SELS"]:
                st["rules"][b].remove(spec)
                return 0, ""
            if rest == ["-S", "SELS"]:
                return 0, "-N SELS\n" + "\n".join(
                    f"-A SELS -s {s[1]}/{128 if b == 'ip6tables' else 32} -m comment --comment sels -j DROP"
                    for s in st["rules"][b])
            return 1, "?"
        return FakeRunner(h), st

    def test_chain_and_rules(self):
        r, st = self.make()
        b = get_backend("iptables", runner=r, which=which_all)
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertTrue(b.block("2001:db8::7")[0])
        self.assertEqual(st["jump"], {"iptables": 1, "ip6tables": 1})
        self.assertEqual(len(st["rules"]["iptables"]), 1)
        self.assertIn(["iptables", "-w", "-I", "SELS", "1", "-s", "203.0.113.9", "-m", "comment", "--comment",
                       "sels", "-j", "DROP"], r.calls)
        self.assertTrue(any(c[0] == "ip6tables" and "2001:db8::7" in c for c in r.calls))
        # 재시작한 새 객체: 체인/점프가 있으면 다시 만들지 않음
        b2 = get_backend("iptables", runner=r, which=which_all)
        b2.block("198.51.100.3")
        self.assertEqual(st["jump"]["iptables"], 1)
        self.assertEqual(b2.list_blocked(), {"203.0.113.9", "198.51.100.3", "2001:db8::7"})
        self.assertTrue(b2.unblock("203.0.113.9")[0])
        self.assertEqual(len(st["rules"]["iptables"]), 1)
        n = len(r.calls)
        self.assertTrue(b2.unblock("203.0.113.9")[0])
        self.assertFalse(any("-D" in c for c in r.calls[n:]))  # -C 실패 → -D 안 함


class TestUfw(unittest.TestCase):
    def make(self, active=True):
        rules = []

        def h(argv, _):
            if argv == ["ufw", "status"]:
                head = "Status: active" if active else "Status: inactive"
                lines = [f"{ip:<26} DENY       Anywhere                   # sels" for ip in rules]
                return 0, head + "\n\nTo                         Action      From\n" + "\n".join(
                    f"Anywhere                   DENY       {ip}                   # sels" for ip in rules) \
                    if lines else head
            if argv[1] in ("insert", "prepend"):
                rules.append(argv[argv.index("from") + 1])
                return 0, "Rule inserted"
            if argv[1] == "delete":
                rules.remove(argv[4])
                return 0, "Rule deleted"
            return 1, ""
        return FakeRunner(h), rules

    def test_block(self):
        r, rules = self.make()
        b = get_backend("ufw", runner=r, which=which_all)
        with mock.patch.object(fw, "_linux", lambda: True):
            self.assertTrue(b.available())
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertEqual(rules, ["203.0.113.9"])
        # 규칙이 하나도 없을 때 'insert 1' 은 위치 오류가 나므로 prepend 를 먼저 쓴다
        self.assertIn(["ufw", "prepend", "deny", "from", "203.0.113.9", "comment", "sels"], r.calls)
        self.assertNotIn(["ufw", "insert", "1", "deny", "from", "203.0.113.9", "comment", "sels"], r.calls)
        self.assertTrue(b.block("2001:db8::2")[0])
        self.assertIn(["ufw", "prepend", "deny", "from", "2001:db8::2", "comment", "sels"], r.calls)
        self.assertEqual(b.list_blocked(), {"203.0.113.9", "2001:db8::2"})
        self.assertTrue(b.unblock("203.0.113.9")[0])
        self.assertIn(["ufw", "delete", "deny", "from", "203.0.113.9"], r.calls)
        self.assertTrue(b.unblock("203.0.113.9")[0])
        self.assertEqual(rules, ["2001:db8::2"])

    def test_old_ufw_without_prepend_falls_back_to_insert(self):
        rules = []

        def h(argv, _):
            if argv == ["ufw", "status"]:
                return 0, "Status: active"
            if argv[1] == "prepend":
                return 1, "ERROR: Invalid syntax"
            if argv[1] == "insert":
                rules.append(argv[argv.index("from") + 1])
                return 0, "Rule inserted"
            return 1, ""
        r = FakeRunner(h)
        b = get_backend("ufw", runner=r, which=which_all)
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertEqual(rules, ["203.0.113.9"])
        self.assertFalse(b.block("2001:db8::2")[0])  # IPv6 는 'insert 1' 로 넣을 수 없다 → 실패로 보고

    def test_inactive_not_available(self):
        r, _ = self.make(active=False)
        with mock.patch.object(fw, "_linux", lambda: True):
            self.assertFalse(get_backend("ufw", runner=r, which=which_all).available())


class TestFirewalld(unittest.TestCase):
    def test_runtime_and_permanent(self):
        rt, perm = set(), set()

        def h(argv, _):
            store = perm if "--permanent" in argv else rt
            last = argv[-1]
            if last == "--state":
                return 0, "running"
            if last == "--list-rich-rules":
                return 0, "\n".join(sorted(rt))
            key, _, rule = last.partition("=")
            if key == "--query-rich-rule":
                return (0, "yes") if rule in store else (1, "no")
            if key == "--add-rich-rule":
                store.add(rule)
                return 0, "success"
            if key == "--remove-rich-rule":
                store.discard(rule)
                return 0, "success"
            return 1, ""
        r = FakeRunner(h)
        b = get_backend("firewalld", runner=r, which=which_all, zone="public")
        self.assertTrue(b.block("203.0.113.9")[0])
        rule4 = 'rule family="ipv4" source address="203.0.113.9" drop'
        self.assertIn(["firewall-cmd", "--zone=public", f"--add-rich-rule={rule4}"], r.calls)
        self.assertIn(["firewall-cmd", "--permanent", "--zone=public", f"--add-rich-rule={rule4}"], r.calls)
        n = len(r.calls)
        self.assertTrue(b.block("203.0.113.9")[0])
        self.assertFalse(any("--add-rich-rule" in c[-1] for c in r.calls[n:]))
        b.block("2001:db8::3")
        self.assertIn('rule family="ipv6" source address="2001:db8::3" drop', rt)
        self.assertEqual(b.list_blocked(), {"203.0.113.9", "2001:db8::3"})
        self.assertTrue(b.unblock("203.0.113.9")[0])
        self.assertNotIn(rule4, rt)
        self.assertNotIn(rule4, perm)
        self.assertTrue(b.persistent)

    def test_bad_zone_ignored(self):
        r = FakeRunner(lambda a, i: (1, ""))
        b = get_backend("firewalld", runner=r, which=which_all, zone="public --panic-on")
        r.calls.clear()
        b.block("203.0.113.9")
        self.assertFalse(any("--panic-on" in " ".join(c) for c in r.calls))


class TestAuto(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(fw, "_linux", lambda: True)
        p.start()
        self.addCleanup(p.stop)

    def pick(self, have, state=None):
        state = state or {}

        def which(n):
            return f"/usr/sbin/{n}" if n in have else None

        def h(argv, _):
            if argv[:3] == ["nft", "list", "tables"]:
                return state.get("nft", (0, ""))
            if argv == ["firewall-cmd", "--state"]:
                return state.get("firewalld", (252, "not running"))
            if argv == ["ufw", "status"]:
                return state.get("ufw", (0, "Status: inactive"))
            return 0, ""
        r = FakeRunner(h)
        return get_backend("auto", runner=r, which=which, is_windows=False).name, r

    def test_order(self):
        self.assertEqual(self.pick({"nft", "firewall-cmd", "ufw", "iptables"},
                                   {"firewalld": (0, "running")})[0], "nftables")
        self.assertEqual(self.pick({"nft", "firewall-cmd", "iptables"},
                                   {"nft": (1, "Operation not permitted"), "firewalld": (0, "running")})[0], "firewalld")
        self.assertEqual(self.pick({"firewall-cmd", "ufw", "iptables"}, {"ufw": (0, "Status: active")})[0], "ufw")
        self.assertEqual(self.pick({"firewall-cmd", "ufw", "iptables"})[0], "iptables")  # 둘 다 비활성
        self.assertEqual(self.pick(set())[0], "dryrun")

    def test_windows_and_names(self):
        self.assertEqual(get_backend("auto", runner=FakeRunner(), which=which_all, is_windows=True).name, "windows")
        self.assertEqual(get_backend("auto", runner=FakeRunner(), which=lambda n: None, is_windows=True).name, "dryrun")
        self.assertEqual(get_backend("nft", runner=FakeRunner(), which=which_all).name, "nftables")
        with self.assertRaises(ValueError):
            get_backend("pf")

    def test_dryrun(self):
        b = get_backend("dryrun")
        self.assertTrue(b.block("203.0.113.1")[0])
        self.assertEqual(b.list_blocked(), {"203.0.113.1"})
        self.assertTrue(b.unblock("203.0.113.1")[0])
        self.assertEqual(b.list_blocked(), set())


if __name__ == "__main__":
    unittest.main()
