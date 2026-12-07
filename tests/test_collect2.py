"""수집 확장 테스트: RFC 5424, syslog TCP, 송신자 허용 목록, journald, 글롭 tail/오프셋 유지."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels.collectors import (FileTailer, JournaldCollector, SenderGate, SyslogServer,  # noqa: E402
                                 TailState, iter_frames)
from sels.parsers import (classify_syslog, parse_firewall, parse_journal, parse_remote,  # noqa: E402
                              parse_syslog)
from sels.rules import Detector  # noqa: E402

CFG = {"detection": {"ssh_bruteforce": {"threshold": 3, "window": 60}}}


class FakeEngine:
    def __init__(self):
        self.events, self.lines = [], []
        self.lock = threading.Lock()

    def ingest(self, parser, line, host=None):
        line = line.rstrip("\r\n")
        if not line.strip():
            return
        with self.lock:
            self.lines.append(line)
        ev = parser(line, host)
        if ev is not None:
            self.ingest_event(ev)

    def ingest_event(self, ev):
        with self.lock:
            self.events.append(ev)

    def wait(self, n, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if len(self.events) >= n:
                    return True
            time.sleep(0.02)
        return False


class TestRfc5424(unittest.TestCase):
    def test_full_with_sd_and_bom(self):
        line = ('<38>1 2026-12-02T10:00:00.123+09:00 web01 sshd 4242 - '
                '[origin ip="10.0.0.1" x="a\\"]b"][meta seq="1"] ﻿Failed password for invalid user oracle '
                'from 198.51.100.7 port 4022 ssh2')
        ev = parse_syslog(line)
        self.assertIsNotNone(ev)
        self.assertEqual((ev.source, ev.host, ev.fields["prog"], ev.fields["pid"]), ("auth", "web01", "sshd", "4242"))
        self.assertEqual((ev.fields["action"], ev.src_ip, ev.user), ("ssh_fail", "198.51.100.7", "oracle"))
        self.assertEqual((ev.fields["facility"], ev.fields["syslog_severity"]), (4, 6))
        self.assertTrue(ev.message.startswith("sshd: Failed"))

    def test_nilvalues(self):
        ev = parse_syslog("<86>1 - - sudo - - - deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id",
                          fallback_host="192.0.2.5")
        self.assertEqual((ev.host, ev.fields["action"], ev.user, ev.fields["pid"]), ("192.0.2.5", "sudo", "deploy", None))
        self.assertNotIn("log_time", ev.fields)

    def test_leading_bom_and_useradd(self):
        ev = parse_syslog("﻿<85>1 2026-12-02T10:00:00Z db01 useradd 77 - - new user: name=backdoor, UID=1001")
        self.assertEqual((ev.fields["action"], ev.user, ev.host), ("user_created", "backdoor", "db01"))

    def test_no_msg(self):
        ev = parse_syslog("<13>1 2026-12-02T10:00:00Z h app - - -")
        self.assertEqual(ev.message, "app: ")

    def test_bruteforce_rule_via_5424(self):
        d = Detector(CFG)
        out = []
        for i in range(4):
            out += d.process(parse_syslog(f"<38>1 2026-12-02T10:00:0{i}Z web01 sshd 1 - - Failed password for "
                                          f"root from 203.0.113.50 port 1 ssh2"))
        self.assertIn("auth.ssh_bruteforce", [a.rule_id for a in out])

    def test_bsd_still_works_and_host_header_preferred(self):
        ev = parse_remote("<38>Dec  2 10:00:00 web02 sshd[1]: Accepted password for a from 198.51.100.1 port 2 ssh2",
                          "192.0.2.9")
        self.assertEqual((ev.host, ev.fields["action"]), ("web02", "ssh_success"))
        ev = parse_remote("<38>1 - - sshd - - - Accepted password for a from 198.51.100.1 port 2 ssh2", "192.0.2.9")
        self.assertEqual(ev.host, "192.0.2.9")

    def test_remote_firewall_and_suricata(self):
        fw = "<4>1 2026-12-02T10:00:00Z fw01 kernel - - - [UFW BLOCK] IN=eth0 SRC=192.0.2.77 DST=10.0.0.5 PROTO=TCP DPT=22"
        self.assertEqual(classify_syslog(fw), "firewall")
        ev = parse_remote(fw, "192.0.2.1")
        self.assertEqual((ev.source, ev.host, ev.src_ip), ("firewall", "fw01", "192.0.2.77"))
        ev = parse_firewall("2026-12-02 10:00:00 DROP TCP 192.0.2.8 10.0.0.5 51000 3389 52 S 0 0 0 - - - RECEIVE",
                            fallback_host="10.9.9.9")
        self.assertEqual(ev.host, "10.9.9.9")
        sur = '<14>1 2026-12-02T10:00:00Z ids suricata - - - {"event_type":"alert","src_ip":"203.0.113.2","alert":{"signature":"x"}}'
        self.assertEqual(classify_syslog(sur), "suricata")
        ev = parse_remote(sur, "192.0.2.3")
        self.assertEqual((ev.source, ev.src_ip, ev.host), ("suricata", "203.0.113.2", "192.0.2.3"))


class TestFraming(unittest.TestCase):
    @staticmethod
    def feeder(data: bytes, step: int = 3):
        chunks = [data[i:i + step] for i in range(0, len(data), step)]

        def recv(_n):
            return chunks.pop(0) if chunks else b""
        return recv

    def test_octet_counting_split_reads(self):
        m1, m2 = b"<13>1 - h a - - - hello", "<13>1 - h a - - - 안녕".encode()
        data = str(len(m1)).encode() + b" " + m1 + str(len(m2)).encode() + b" " + m2
        self.assertEqual(list(iter_frames(self.feeder(data))), [m1, m2])

    def test_newline_and_nul(self):
        data = b"<13>a\n<13>b\r\n\x00<13>c\x00<13>tail-no-newline"
        self.assertEqual(list(iter_frames(self.feeder(data, 4))), [b"<13>a", b"<13>b\r", b"<13>c", b"<13>tail-no-newline"])

    def test_max_size(self):
        big = b"<13>" + b"A" * 500 + b"\n<13>ok\n"
        self.assertEqual(list(iter_frames(self.feeder(big, 50), max_message=100)), [b"<13>" + b"A" * 96, b"<13>ok"])
        # 너무 큰 옥텟 프레임은 연결 종료
        self.assertEqual(list(iter_frames(self.feeder(b"99999 x"), max_message=100)), [])


class TestSyslogServer(unittest.TestCase):
    def start(self, **kw):
        eng = FakeEngine()
        srv = SyslogServer("127.0.0.1", 0, eng, **kw)
        srv.start()
        self.addCleanup(srv.stop)
        return eng, srv

    def test_tcp_both_framings(self):
        eng, srv = self.start(protocols=["udp", "tcp"])
        m = b"<38>1 2026-12-02T10:00:00Z - sshd 9 - - Failed password for root from 203.0.113.9 port 1 ssh2"
        with socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=5) as s:
            s.sendall(str(len(m)).encode() + b" " + m)
            s.sendall(b"<38>Dec  2 10:00:00 web9 sshd[1]: Invalid user x from 203.0.113.10 port 2\n")
        self.assertTrue(eng.wait(2))
        e1, e2 = sorted(eng.events, key=lambda e: e.fields["action"])
        self.assertEqual((e1.host, e1.fields["action"]), ("127.0.0.1", "ssh_fail"))  # 헤더 호스트 없음 → 송신자
        self.assertEqual((e2.host, e2.fields["action"]), ("web9", "ssh_invalid"))
        # UDP 도 계속 동작
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<38>Dec  2 10:00:00 web8 sudo[1]: bob : TTY=x ; COMMAND=/bin/ls", ("127.0.0.1", srv.udp_port))
        u.close()
        self.assertTrue(eng.wait(3))
        self.assertEqual(eng.events[2].fields["action"], "sudo")

    def test_allowlist_denies(self):
        eng, srv = self.start(protocols=["udp", "tcp"], allow=["10.0.0.0/8"])
        with socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=5) as s:
            try:
                s.sendall(b"<38>Dec  2 10:00:00 h sshd[1]: Invalid user x from 203.0.113.10 port 2\n")
                s.recv(10)
            except OSError:
                pass
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<38>Dec  2 10:00:00 h sshd[1]: Invalid user y from 203.0.113.11 port 2", ("127.0.0.1", srv.udp_port))
        u.close()
        self.assertFalse(eng.wait(1, timeout=0.7))

    def test_max_connections(self):
        eng, srv = self.start(protocols=["tcp"], max_connections=1)
        a = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=5)
        self.addCleanup(a.close)
        a.sendall(b"<38>Dec  2 10:00:00 h sshd[1]: Invalid user a from 203.0.113.1 port 2\n")
        self.assertTrue(eng.wait(1))
        b = socket.create_connection(("127.0.0.1", srv.tcp_port), timeout=5)
        b.settimeout(3)
        try:
            b.sendall(b"<38>Dec  2 10:00:00 h sshd[1]: Invalid user b from 203.0.113.2 port 2\n")
            self.assertEqual(b.recv(10), b"")  # 서버가 바로 닫음
        except OSError:
            pass
        b.close()
        time.sleep(0.3)
        self.assertEqual(len(eng.events), 1)

    def test_gate(self):
        g = SenderGate(["192.168.0.0/24", "2001:db8::/32", "bogus"])
        self.assertTrue(g.check("192.168.0.10"))
        self.assertTrue(g.check("::ffff:192.168.0.11"))
        self.assertTrue(g.check("2001:db8::5"))
        self.assertFalse(g.check("192.168.1.1"))
        self.assertFalse(g.check("not-an-ip"))
        self.assertTrue(SenderGate(None).check("8.8.8.8"))


class TestJournald(unittest.TestCase):
    REC = {"__CURSOR": "s=abc;i=1", "__REALTIME_TIMESTAMP": "1764637200000000", "_HOSTNAME": "web01",
           "_COMM": "sshd", "SYSLOG_IDENTIFIER": "sshd", "_PID": "812",
           "MESSAGE": "Failed password for invalid user admin from 198.51.100.23 port 5000 ssh2"}

    def test_mapping(self):
        ev = parse_journal(self.REC)
        self.assertEqual((ev.source, ev.host, ev.fields["prog"], ev.fields["pid"], ev.fields["action"]),
                         ("auth", "web01", "sshd", "812", "ssh_fail"))
        self.assertEqual((ev.src_ip, ev.user, ev.ts), ("198.51.100.23", "admin", 1764637200.0))
        # SYSLOG_IDENTIFIER 없으면 _COMM, MESSAGE 가 바이트 배열이어도 처리
        ev = parse_journal({"_COMM": "useradd", "MESSAGE": list(b"new user: name=evil, UID=1002")})
        self.assertEqual((ev.fields["action"], ev.user), ("user_created", "evil"))
        ev = parse_journal({"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "bob : TTY=pts/1 ; USER=root ; COMMAND=/bin/sh"})
        self.assertEqual(ev.fields["action"], "sudo")
        self.assertIsNone(parse_journal({"_COMM": "x"}))
        self.assertIsNone(parse_journal("nope"))

    def test_cursor_persistence_and_argv(self):
        d = tempfile.mkdtemp()
        cf = os.path.join(d, "j.cursor")
        eng = FakeEngine()
        j = JournaldCollector(eng, cf, identifiers=["sshd", "bad;rm -rf"], units=["ssh.service"])
        argv = j.build_argv()
        self.assertEqual(argv[:4], ["journalctl", "-f", "-o", "json"])
        self.assertIn("--since", argv)
        self.assertIn("SYSLOG_IDENTIFIER=sshd", argv)
        self.assertNotIn("SYSLOG_IDENTIFIER=bad;rm -rf", argv)
        r2 = dict(self.REC, __CURSOR="s=abc;i=2", MESSAGE="Accepted password for bob from 198.51.100.24 port 1 ssh2")
        lines = [json.dumps(self.REC).encode(), b"not json", b"", json.dumps(r2).encode()]
        self.assertEqual(j.consume(lines), 2)
        self.assertEqual([e.fields["action"] for e in eng.events], ["ssh_fail", "ssh_success"])
        with open(cf, encoding="utf-8") as f:
            self.assertEqual(f.read(), "s=abc;i=2")
        j2 = JournaldCollector(eng, cf)
        argv = j2.build_argv()
        self.assertEqual(argv[argv.index("--after-cursor") + 1], "s=abc;i=2")
        self.assertNotIn("--since", argv)

    def test_restart_with_backoff(self):
        calls = []

        class P:
            def __init__(self, argv, **kw):
                calls.append((argv, kw))
                self.stdout = iter([json.dumps(TestJournald.REC).encode()])

            def wait(self):
                return 1

            def terminate(self):
                pass
        eng = FakeEngine()
        j = JournaldCollector(eng, None, popen=P, max_backoff=0.05)
        with mock.patch("sels.collectors._is_windows", lambda: False):
            j.start()
            time.sleep(0.5)
            j.stop()
            j.join(2)
        self.assertGreaterEqual(len(calls), 2)
        self.assertFalse(calls[0][1].get("shell"))
        self.assertEqual(calls[0][0][:4], ["journalctl", "-f", "-o", "json"])
        self.assertGreaterEqual(len(eng.events), 2)

    def test_windows_exits(self):
        j = JournaldCollector(FakeEngine(), None, popen=lambda *a, **k: self.fail("실행되면 안 됨"))
        with mock.patch("sels.collectors._is_windows", lambda: True):
            j.start()
            j.join(2)
        self.assertFalse(j.is_alive())


class TestTail(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.state_path = os.path.join(self.d, "state.json")

    def w(self, name, text, mode="a", mtime=None):
        p = os.path.join(self.d, name)
        with open(p, mode, encoding="utf-8", newline="") as f:
            f.write(text)
        if mtime is not None:
            os.utime(p, (mtime, mtime))
        return p

    def drain(self, t):
        for _ in range(20):
            if not t.step():
                break

    def test_glob_newest_and_switch(self):
        now = time.time()
        self.w("u_ex261130.log", "old1\n", mtime=now - 200)
        self.w("u_ex261201.log", "prev1\n", mtime=now - 100)
        eng = FakeEngine()
        t = FileTailer(os.path.join(self.d, "u_ex*.log"), "web", eng, start_at="start")
        self.drain(t)
        self.assertEqual(eng.lines, ["prev1"])  # 가장 최신 파일만, 처음부터
        self.w("u_ex261201.log", "prev2\nparti", mtime=now - 50)
        self.w("u_ex261202.log", "new1\n", mtime=now)
        self.drain(t)
        self.assertEqual(eng.lines, ["prev1", "prev2", "parti", "new1"])  # 이전 파일을 끝까지 읽고 전환
        self.assertTrue(t.cur.endswith("u_ex261202.log"))

    def test_end_default_without_state(self):
        self.w("a.log", "x1\n")
        eng = FakeEngine()
        t = FileTailer(os.path.join(self.d, "a.log"), "auth", eng, state=TailState(self.state_path))
        self.drain(t)
        self.w("a.log", "x2\n")
        self.drain(t)
        self.assertEqual(eng.lines, ["x2"])

    def test_resume_offsets(self):
        p = self.w("auth.log", "l1\nl2\n")
        st = TailState(self.state_path)
        eng = FakeEngine()
        t = FileTailer(p, "auth", eng, start_at="start", state=st)
        self.drain(t)
        self.w("auth.log", "l3\npart")
        self.drain(t)
        st.flush(force=True)
        self.assertEqual(eng.lines, ["l1", "l2", "l3"])
        # 꺼져 있는 동안 추가된 줄
        self.w("auth.log", "ial\nl4\n")
        eng2 = FakeEngine()
        t2 = FileTailer(p, "auth", eng2, state=TailState(self.state_path))  # 기본 resume
        self.drain(t2)
        self.assertEqual(eng2.lines, ["partial", "l4"])  # 중복/누락 없음
        # start_at=end 는 상태를 무시
        eng3 = FakeEngine()
        t3 = FileTailer(p, "auth", eng3, start_at="end", state=TailState(self.state_path))
        self.drain(t3)
        self.assertEqual(eng3.lines, [])

    def test_resume_after_truncate(self):
        p = self.w("t.log", "aaaa\nbbbb\n")
        st = TailState(self.state_path)
        t = FileTailer(p, "auth", FakeEngine(), start_at="start", state=st)
        self.drain(t)
        st.flush(force=True)
        self.w("t.log", "z\n", mode="w")  # 꺼져 있는 동안 잘림
        eng = FakeEngine()
        self.drain(FileTailer(p, "auth", eng, state=TailState(self.state_path)))
        self.assertEqual(eng.lines, ["z"])

    def test_glob_resume_finishes_old_file(self):
        now = time.time()
        p1 = self.w("u_ex1.log", "a1\n", mtime=now - 100)
        st = TailState(self.state_path)
        t = FileTailer(os.path.join(self.d, "u_ex*.log"), "web", FakeEngine(), start_at="start", state=st)
        self.drain(t)
        st.flush(force=True)
        self.w("u_ex1.log", "a2\n", mtime=now - 50)
        self.w("u_ex2.log", "b1\n", mtime=now)
        eng = FakeEngine()
        t2 = FileTailer(os.path.join(self.d, "u_ex*.log"), "web", eng, state=TailState(self.state_path))
        self.drain(t2)
        self.assertEqual(eng.lines, ["a2", "b1"])
        self.assertTrue(os.path.exists(p1))


if __name__ == "__main__":
    unittest.main()
