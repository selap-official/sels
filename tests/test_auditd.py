"""auditd 파서(parse_auditd / AuditdParser)와 Sigma auditd 보기 시험."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sels.parsers import AuditdParser, make_parser, parse_auditd  # noqa: E402
from sels.sigma import event_fields, event_logsource, logsource_supported  # noqa: E402

S = "msg=audit(1733100000.123:456):"
EXEC = [
    f'type=SYSCALL {S} arch=c000003e syscall=59 success=yes exit=0 a0=55d1 a1=55d2 a2=55d3 a3=0 items=2 '
    'ppid=900 pid=901 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 '
    'comm="curl" exe="/usr/bin/curl" key="exec"',
    f'type=EXECVE {S} argc=3 a0="curl" a1="-s" a2=687474703A2F2F6578616D706C652E636F6D2F6120622E7368',
    f'type=CWD {S} cwd="/root"',
    f'type=PATH {S} item=0 name="/usr/bin/curl" inode=1 dev=08:01 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL',
    f'type=PROCTITLE {S} proctitle=6375726C002D73',
    f'type=EOE {S}',
]


class ParseAuditdTest(unittest.TestCase):
    def test_lone_execve_line(self):
        ev = parse_auditd('type=EXECVE msg=audit(1733100000.1:7): argc=2 a0="id" a1="-u"')
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source, "auditd")
        self.assertEqual(ev.fields["cmd"], "id -u")
        self.assertEqual(ev.fields["type"], "EXECVE")
        self.assertAlmostEqual(ev.ts, 1733100000.1)

    def test_hex_args_decoded(self):
        ev = parse_auditd(EXEC[1])
        self.assertEqual(ev.fields["a2"], "http://example.com/a b.sh")
        self.assertEqual(ev.fields["cmd"], "curl -s http://example.com/a b.sh")

    def test_long_arg_chunks(self):
        ev = parse_auditd('type=EXECVE msg=audit(1.0:1): argc=2 a0="echo" a1_len=6 a1[0]=616263 a1[1]="def"')
        self.assertEqual(ev.fields["cmd"], "echo abcdef")

    def test_multi_record_string(self):
        ev = parse_auditd("\n".join(EXEC))
        f = ev.fields
        self.assertEqual(f["type"], "SYSCALL")
        self.assertEqual(f["exe"], "/usr/bin/curl")
        self.assertEqual(f["syscall_name"], "execve")
        self.assertEqual(f["cwd"], "/root")
        self.assertEqual(f["key"], "exec")
        self.assertEqual(f["auid"], "1000")
        self.assertEqual(f["syscall_a0"], "55d1")  # SYSCALL 의 a0 은 EXECVE 인자와 섞이지 않음
        self.assertEqual(f["a0"], "curl")
        self.assertEqual(f["proctitle"], "curl -s")

    def test_malformed(self):
        for bad in ("", "hello world", "type=SYSCALL msg=audit(abc): x=1", "type=EOE msg=audit(1.0:1): ",
                    "Dec  2 10:00:00 web01 sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2"):
            self.assertIsNone(parse_auditd(bad), bad)
        p = AuditdParser()
        for bad in ("garbage", "type=FOO", ""):
            self.assertIsNone(p(bad))
        self.assertEqual(p.flush(), [])

    def test_user_record_and_enriched(self):
        line = ("type=USER_CMD msg=audit(1733100001.000:9): pid=1 uid=1000 auid=1000 ses=1 "
                "msg='cwd=\"/home/a\" cmd=6C73202D6C terminal=pts/0 res=success'\x1dUID=\"alice\" AUID=\"alice\"")
        ev = parse_auditd(line)
        self.assertEqual(ev.fields["cmd"], "ls -l")
        self.assertEqual(ev.fields["res"], "success")
        self.assertEqual(ev.user, "alice")

    def test_node_prefix_and_syslog_header(self):
        ev = parse_auditd('node=db01 type=EXECVE msg=audit(1.0:2): argc=1 a0="whoami"')
        self.assertEqual(ev.host, "db01")
        ev = parse_auditd('Dec  2 10:00:00 web01 audit: type=EXECVE msg=audit(1.0:3): argc=1 a0="id"')
        self.assertEqual(ev.host, "web01")
        self.assertEqual(ev.fields["cmd"], "id")


class AuditdParserTest(unittest.TestCase):
    def test_eoe_flush(self):
        p = AuditdParser()
        outs = [p(x) for x in EXEC]
        self.assertTrue(all(o is None for o in outs[:-1]))
        ev = outs[-1]
        self.assertEqual(ev.fields["cmd"], "curl -s http://example.com/a b.sh")
        self.assertEqual(ev.raw.count("\n"), len(EXEC) - 2)  # EOE 줄은 raw 에 넣지 않음
        self.assertEqual(p.pending, {})

    def test_new_serial_emits_previous(self):
        p = AuditdParser()
        for x in EXEC[:3]:
            self.assertIsNone(p(x))
        ev = p('type=USER_LOGIN msg=audit(1733100002.000:457): pid=5 uid=0 auid=1000 ses=4 '
               "msg='op=login acct=\"bob\" exe=\"/usr/sbin/sshd\" hostname=? addr=203.0.113.9 terminal=ssh res=failed'")
        self.assertEqual(ev.fields["audit_id"], "1733100000.123:456")
        self.assertEqual(ev.fields["cwd"], "/root")
        rest = p.flush()
        self.assertEqual(len(rest), 1)
        self.assertEqual(rest[0].fields["acct"], "bob")
        self.assertEqual(rest[0].src_ip, "203.0.113.9")
        self.assertEqual(rest[0].fields["res"], "failed")

    def test_late_lines_of_emitted_serial_dropped(self):
        p = AuditdParser()
        for x in EXEC:
            p(x)
        self.assertIsNone(p(EXEC[3]))
        self.assertEqual(p.flush(), [])

    def test_bounded_buffer(self):
        p = AuditdParser(max_serials=8)
        for i in range(1000):
            p(f'type=PATH msg=audit(1.0:{i}): item=0 name="/tmp/f{i}" nametype=CREATE')
            p.current = None  # 섞여 들어오는 경우를 흉내: 끝나지 않은 serial 이 계속 쌓임
        self.assertLessEqual(len(p.pending), 8)
        self.assertLessEqual(len(p.done), 8)

    def test_record_cap(self):
        p = AuditdParser()
        for i in range(500):
            p(f'type=PATH msg=audit(1.0:1): item={i} name="/tmp/x{i}" nametype=NORMAL')
        ev = p.flush()[0]
        self.assertLessEqual(ev.raw.count("\n"), 64)

    def test_make_parser(self):
        self.assertIsInstance(make_parser("auditd"), AuditdParser)


class SigmaViewTest(unittest.TestCase):
    def test_process_creation_view(self):
        ev = parse_auditd("\n".join(EXEC))
        prods, svcs, cats = event_logsource(ev)
        self.assertEqual((prods, svcs, cats), (("linux",), ("auditd",), ("process_creation",)))
        f = event_fields(ev)
        self.assertEqual(f["Image"], "/usr/bin/curl")
        self.assertEqual(f["CommandLine"], "curl -s http://example.com/a b.sh")
        self.assertEqual(f["CurrentDirectory"], "/root")
        self.assertEqual(f["User"], "0")

    def test_file_event_view(self):
        s = "msg=audit(1733100003.5:900):"
        ev = parse_auditd("\n".join([
            f'type=SYSCALL {s} arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ff a2=241 a3=1b6 '
            'items=2 ppid=1 pid=2 auid=1000 uid=1000 comm="bash" exe="/usr/bin/bash" key="ssh"',
            f'type=CWD {s} cwd="/home/alice"',
            f'type=PATH {s} item=0 name="/home/alice/.ssh/" nametype=PARENT',
            f'type=PATH {s} item=1 name="/home/alice/.ssh/authorized_keys" nametype=NORMAL',
        ]))
        self.assertEqual(event_logsource(ev)[2], ("file_event",))
        self.assertEqual(event_fields(ev)["TargetFilename"], "/home/alice/.ssh/authorized_keys")
        # 읽기 전용 열기(O_RDONLY)는 file_event 가 아님
        ev2 = parse_auditd(ev.raw.replace("a2=241", "a2=0"))
        self.assertEqual(event_logsource(ev2)[2], ())

    def test_relative_create_path(self):
        s = "msg=audit(1.0:5):"
        ev = parse_auditd("\n".join([
            f'type=SYSCALL {s} arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=c1 a3=0 exe="/usr/bin/touch"',
            f'type=CWD {s} cwd="/etc/cron.d"',
            f'type=PATH {s} item=0 name="/etc/cron.d" nametype=PARENT',
            f'type=PATH {s} item=1 name="job" nametype=CREATE',
        ]))
        self.assertEqual(event_fields(ev)["TargetFilename"], "/etc/cron.d/job")

    def test_logsource_supported(self):
        for ls in ({"product": "linux", "service": "auditd"},
                   {"product": "linux", "category": "process_creation"},
                   {"product": "linux", "category": "file_event"}):
            self.assertTrue(logsource_supported(ls)[0], ls)
        self.assertFalse(logsource_supported({"product": "linux", "category": "registry_set"})[0])


if __name__ == "__main__":
    unittest.main()
