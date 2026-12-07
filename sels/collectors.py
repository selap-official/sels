"""로그 수집기: 파일 tail(글롭/오프셋 유지), syslog(UDP/TCP) 수신, journald, Windows 이벤트 로그."""
from __future__ import annotations

import glob as _glob
import ipaddress
import json
import logging
import os
import re
import socket
import socketserver
import subprocess
import threading
import time

from .parsers import SSHD_PROGS, clean_ip, make_parser, parse_journal, parse_remote, parse_winevent

log = logging.getLogger("sels.collect")


# ---------------------------------------------------------------- 공통: 상태 파일 (원자적 저장)
def _atomic_write(path: str, text: str):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


class TailState:
    """FileTailer 들의 읽은 위치(오프셋)를 JSON 파일 하나에 저장한다. 여러 스레드가 공유한다."""

    def __init__(self, path: str, min_interval: float = 2.0):
        self.path, self.min_interval = path, min_interval
        self.lock = threading.Lock()
        self.data: dict = {}
        self.dirty, self.last_save = False, 0.0
        try:
            with open(path, encoding="utf-8") as f:
                v = json.load(f)
            if isinstance(v, dict):
                self.data = v
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as e:
            log.warning("tail 상태 파일을 읽지 못해 무시합니다 %s: %s", path, e)

    def get(self, key: str) -> dict | None:
        with self.lock:
            v = self.data.get(key)
            return dict(v) if isinstance(v, dict) else None

    def set(self, key: str, value: dict):
        with self.lock:
            if self.data.get(key) != value:
                self.data[key] = value
                self.dirty = True

    def flush(self, force: bool = False):
        with self.lock:
            if not self.dirty or (not force and time.time() - self.last_save < self.min_interval):
                return
            text = json.dumps(self.data, ensure_ascii=False, indent=1)
            self.dirty, self.last_save = False, time.time()
        try:
            _atomic_write(self.path, text)
        except OSError as e:
            log.warning("tail 상태 저장 실패 %s: %s", self.path, e)


# ---------------------------------------------------------------- 파일 tail
def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p))


class FileTailer(threading.Thread):
    """파일 끝을 따라가며 새 줄을 읽는다. 로그 회전(rotate)과 잘림(truncate)을 처리한다.

    - path 에 * ? [ 가 있으면 글롭: 가장 최신 파일을 따라가고(IIS u_ex*.log 등), 새 파일이 생기면
      현재 파일을 끝까지 읽은 뒤 다음 파일로 넘어간다.
    - start_at: end(끝부터) | start(처음부터) | resume(상태 파일의 위치부터, 없으면 end)
    - state(TailState) 를 주면 재시작해도 중복/누락 없이 이어서 읽는다.
    """

    def __init__(self, path: str, kind: str, engine, host: str | None = None,
                 from_start: bool = False, interval: float = 1.0, start_at: str | None = None,
                 state: TailState | None = None, state_key: str | None = None):
        super().__init__(name=f"tail:{os.path.basename(path)}", daemon=True)
        self.path, self.kind, self.engine, self.host = path, kind, engine, host
        self.parser = make_parser(kind)
        self.from_start, self.interval = from_start, interval
        start_at = (start_at or ("start" if from_start else "resume")).lower()
        if start_at not in ("end", "start", "resume"):
            raise ValueError("start_at 은 end / start / resume 중 하나")
        self.start_at = start_at
        self.is_glob = any(c in path for c in "*?[")
        self.state = state
        self.key = state_key or f"{kind}:{_norm(path)}"
        self.cur: str | None = None
        self.pos = 0
        self.ino = None
        self.buf = b""
        self.first = True
        self.warned = False
        self._stop_ev = threading.Event()
        # 여러 줄을 모아 사건 하나를 만드는 파서(auditd)는 다음 줄이 와야 앞 사건을 내보낸다. 로그가 조용해지면
        # 마지막 사건이 다음 줄이 올 때까지(몇 분, 몇 시간) 나가지 않으므로, 이만큼(초) 새 줄이 없으면 내보낸다.
        self.idle_flush = 2.0
        self._last_data = time.monotonic()

    # -------------------------------------------------- 파일 선택
    @staticmethod
    def _order(p: str):
        try:
            return (os.stat(p).st_mtime, os.path.basename(p))
        except OSError:
            return (0.0, os.path.basename(p))

    def _candidates(self) -> list[str]:
        if not self.is_glob:
            return [self.path] if os.path.isfile(self.path) else []
        return [p for p in _glob.glob(self.path) if os.path.isfile(p)]

    def _newest(self) -> str | None:
        c = self._candidates()
        return max(c, key=self._order) if c else None

    def _next_after(self, cur: str) -> str | None:
        """글롭 모드: 현재 파일보다 새로운 파일 중 가장 오래된 것 (중간 파일을 건너뛰지 않기 위해)."""
        k = self._order(cur)
        newer = [p for p in self._candidates() if _norm(p) != _norm(cur) and self._order(p) > k]
        return min(newer, key=self._order) if newer else None

    def _open_first(self) -> bool:
        saved = self.state.get(self.key) if (self.state and self.start_at == "resume") else None
        if saved and saved.get("file") and os.path.isfile(saved["file"]) and \
                (self.is_glob or _norm(saved["file"]) == _norm(self.path)):
            st = os.stat(saved["file"])
            pos, ino = int(saved.get("pos") or 0), saved.get("ino")
            same = not ino or not st.st_ino or ino == st.st_ino
            self.cur, self.ino = saved["file"], st.st_ino
            self.pos = pos if (same and st.st_size >= pos) else 0  # 꺼져 있는 동안 회전/잘림 → 처음부터
            log.info("이전 위치에서 이어 읽기: %s @%d", self.cur, self.pos)
            return True
        path = self._newest()
        if path is None:
            return False
        st = os.stat(path)
        self.cur, self.ino = path, st.st_ino
        # 시작할 때 없던 파일이 나중에 생겼으면(self.warned) 그 안의 내용은 전부 새 로그다 → 처음부터 읽는다.
        # 시작할 때 이미 있던 파일만 끝에서부터 읽는다(예전 로그로 경보를 쏟아내지 않게).
        self.pos = 0 if (self.start_at == "start" or self.warned) else st.st_size
        return True

    def _switch(self, path: str):
        self._flush_buf()
        self.cur, self.pos, self.ino, self.buf = path, 0, None, b""
        log.info("새 로그 파일로 전환: %s", path)

    def _flush_buf(self):
        if self.buf.strip():
            self.engine.ingest(self.parser, self.buf.decode("utf-8", errors="replace"), self.host)
        self.buf = b""

    def flush_parser(self, force: bool = False) -> int:
        """파서가 모으고 있는 사건을 내보낸다. force 가 아니면 idle_flush 초 동안 새 줄이 없었을 때만."""
        has = getattr(self.parser, "has_pending", None)
        flush = getattr(self.parser, "flush", None)
        if has is None or flush is None or not has():
            return 0
        if not force and time.monotonic() - self._last_data < self.idle_flush:
            return 0
        n = 0
        for ev in flush():
            try:
                self.engine.ingest_event(ev)
                n += 1
            except Exception as e:  # noqa: BLE001  수집 스레드는 죽으면 안 된다
                log.warning("모아 둔 사건 처리 오류 %s: %s", self.path, e)
        return n

    def _save(self):
        if self.state and self.cur:
            self.state.set(self.key, {"file": self.cur, "pos": self.pos - len(self.buf), "ino": self.ino or 0})

    # -------------------------------------------------- 한 번 확인 (테스트에서 직접 호출 가능)
    def step(self) -> bool:
        """새 데이터를 읽었거나 파일을 바꿨으면 True."""
        if self.cur is None:
            if self.first:
                ok = self._open_first()
            else:
                path = self._newest()
                ok = path is not None
                if ok:
                    self.cur, self.pos, self.ino, self.buf = path, 0, None, b""
            if not ok:
                if not self.warned:
                    log.warning("로그 파일을 기다리는 중: %s", self.path)
                    self.warned = True
                return False
            self.first, self.warned = False, False
        try:
            st = os.stat(self.cur)
        except OSError:
            if self.is_glob:  # 지워진 파일: 다음에 최신 파일을 처음부터
                self.cur = None
                return False
            if not self.warned:
                log.warning("로그 파일을 기다리는 중: %s", self.path)
                self.warned = True
            return False
        self.warned = False
        if (self.ino and st.st_ino and st.st_ino != self.ino) or st.st_size < self.pos:
            # 회전 또는 잘림. 줄바꿈 없이 끝난 마지막 줄을 들고 있었다면 버리지 않고 내보낸다 (글롭 모드의
            # 파일 전환과 같게). 버리면 회전 직전의 마지막 줄 하나가 사라진다.
            self._flush_buf()
            self.pos = 0
        self.ino = st.st_ino
        if st.st_size > self.pos:
            try:
                with open(self.cur, "rb") as f:
                    f.seek(self.pos)
                    data = f.read(8 * 1024 * 1024)
            except OSError as e:
                log.warning("읽기 실패 %s: %s", self.cur, e)
                return False
            self.pos += len(data)
            self._last_data = time.monotonic()
            lines = (self.buf + data).split(b"\n")
            self.buf = lines.pop()  # 아직 끝나지 않은 마지막 줄
            for raw in lines:
                self.engine.ingest(self.parser, raw.decode("utf-8", errors="replace"), self.host)
            self._save()
            return True
        if self.is_glob:
            nxt = self._next_after(self.cur)
            if nxt:
                self._switch(nxt)
                self._save()
                return True
        self.flush_parser()   # 새 줄이 없다: 조용한 시간이 충분히 지났으면 모아 둔 사건을 내보낸다
        return False

    def stop(self):
        self._stop_ev.set()

    def run(self):
        while not self._stop_ev.is_set():
            try:
                got = self.step()
            except Exception as e:  # noqa: BLE001  수집 스레드는 죽으면 안 된다
                log.warning("tail 오류 %s: %s", self.path, e)
                got = False
            if self.state:
                self.state.flush()
            if not got:
                self._stop_ev.wait(self.interval if self.cur else self.interval * 3)
        try:
            self.flush_parser(force=True)   # 멈출 때: 모으던 사건을 버리지 않는다
        except Exception as e:  # noqa: BLE001
            log.warning("tail 종료 처리 오류 %s: %s", self.path, e)
        if self.state:
            self.state.flush(force=True)


# ---------------------------------------------------------------- syslog 수신 (UDP + TCP)
class SenderGate:
    """syslog 송신자 IP 허용 목록. 비어 있으면 모두 허용하되 새 송신자를 로그로 남긴다."""

    def __init__(self, allow=None):
        self.nets = []
        for n in allow or []:
            try:
                self.nets.append(ipaddress.ip_network(str(n).strip(), strict=False))
            except ValueError:
                log.warning("syslog 허용 목록 항목 무시(형식 오류): %s", n)
        if allow and not self.nets:
            log.warning("syslog 허용 목록에 올바른 항목이 없어 모든 송신자를 거부합니다")
        self.restricted = bool(allow)
        self.seen: set = set()
        self.denied: dict = {}
        self.lock = threading.Lock()

    def check(self, ip: str | None) -> bool:
        ip = clean_ip(ip) or ""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        ok = (not self.restricted) or any(addr in n for n in self.nets if n.version == addr.version)
        with self.lock:
            if ok:
                if ip not in self.seen and len(self.seen) < 5000:
                    self.seen.add(ip)
                    log.info("새 syslog 송신자: %s", ip)
            else:
                now = time.time()
                if now - self.denied.get(ip, 0) > 300:  # 같은 IP 는 5분에 한 번만 기록
                    if len(self.denied) > 5000:
                        self.denied.clear()
                    self.denied[ip] = now
                    log.warning("허용되지 않은 syslog 송신자 차단: %s", ip)
        return ok


def iter_frames(recv, max_message: int = 65536, chunk: int = 65536):
    """TCP syslog 스트림을 메시지 단위로 나눈다 (RFC 6587).

    - 옥텟 카운팅: "<길이> <메시지>"  (첫 글자가 숫자)
    - 줄바꿈 구분: "<메시지>\\n" (NUL 구분도 허용)
    너무 긴 줄바꿈 메시지는 max_message 로 자르고 나머지를 버린다. 너무 긴 옥텟 프레임은 연결을 끊는다.
    """
    buf, skipping = b"", False
    while True:
        while buf:
            if skipping:
                m = re.search(rb"[\n\x00]", buf)
                if not m:
                    buf = b""
                    break
                buf, skipping = buf[m.end():], False
                continue
            m = re.match(rb"(\d{1,10}) ", buf)
            if m:
                n = int(m.group(1))
                if n > max_message:
                    log.warning("syslog TCP 프레임이 너무 큽니다(%d 바이트) - 연결 종료", n)
                    return
                start = m.end()
                if len(buf) < start + n:
                    break  # 더 받아야 함
                yield buf[start:start + n]
                buf = buf[start + n:]
                continue
            if re.match(rb"\d{1,10}$", buf):
                break  # 옥텟 길이를 아직 다 못 받음
            m = re.search(rb"[\n\x00]", buf)
            if m:
                frame, buf = buf[:m.start()], buf[m.end():]
                if frame.strip():
                    yield frame[:max_message]
                continue
            if len(buf) > max_message:
                yield buf[:max_message]
                buf, skipping = b"", True
            break
        try:
            data = recv(chunk)
        except (socket.timeout, OSError):
            data = b""
        if not data:
            if buf.strip() and not skipping and not re.match(rb"\d{1,10}( |$)", buf):
                yield buf[:max_message]
            return
        buf += data


class _UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True

    def verify_request(self, request, client_address):
        return self.owner.gate.check(client_address[0])


class _UDPServer6(_UDPServer):
    address_family = socket.AF_INET6


class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"  # Windows 의 SO_REUSEADDR 는 포트 가로채기를 허용하므로 끈다
    active = 0

    def verify_request(self, request, client_address):
        if not self.owner.gate.check(client_address[0]):
            return False
        with self.owner.lock:
            if self.active >= self.owner.max_connections:
                log.warning("syslog TCP 동시 연결 상한(%d) 초과 - %s 거부", self.owner.max_connections,
                            client_address[0])
                return False
            self.active += 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.owner.lock:
                self.active -= 1


class _TCPServer6(_TCPServer):
    address_family = socket.AF_INET6


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.owner.ingest_bytes(self.request[0], self.client_address[0])


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        owner = self.server.owner
        self.request.settimeout(owner.idle_timeout)
        for frame in iter_frames(self.request.recv, owner.max_message):
            owner.ingest_bytes(frame, self.client_address[0])


class SyslogServer(threading.Thread):
    """다른 서버/장비(리눅스, 방화벽, 공유기, Suricata 등)가 보내는 syslog 를 UDP/TCP 로 받는다.

    RFC 3164(BSD)/RFC 5424 모두 처리. 헤더에 호스트가 없으면 보낸 쪽 IP 를 호스트로 쓴다.
    """

    def __init__(self, host: str, port: int, engine, protocols=("udp",), tcp_port: int | None = None,
                 allow=None, max_message: int = 65536, max_connections: int = 50, idle_timeout: float = 300.0):
        super().__init__(name="syslog", daemon=True)
        self.engine = engine
        self.gate = SenderGate(allow)
        self.lock = threading.Lock()
        self.max_message = max(256, int(max_message))
        self.max_connections = max(1, int(max_connections))
        self.idle_timeout = float(idle_timeout)
        protocols = [p.lower() for p in ([protocols] if isinstance(protocols, str) else protocols)]
        v6 = ":" in host
        self.udp = self.tcp = None
        if "udp" in protocols:
            self.udp = (_UDPServer6 if v6 else _UDPServer)((host, port), _UDPHandler)
            self.udp.max_packet_size = self.max_message
            self.udp.owner = self
            log.info("syslog 수신 대기 %s:%s/udp", host, self.udp.server_address[1])
        if "tcp" in protocols:
            tp = port if tcp_port is None else int(tcp_port)
            self.tcp = (_TCPServer6 if v6 else _TCPServer)((host, tp), _TCPHandler)
            self.tcp.owner = self
            log.info("syslog 수신 대기 %s:%s/tcp", host, self.tcp.server_address[1])
        if not (self.udp or self.tcp):
            raise ValueError("syslog protocols 에 udp 또는 tcp 가 있어야 합니다")
        if not self.gate.restricted:
            log.info("syslog 송신자 허용 목록이 없어 모든 송신자를 받습니다 (allow 설정 권장)")

    @property
    def udp_port(self):
        return self.udp.server_address[1] if self.udp else None

    @property
    def tcp_port(self):
        return self.tcp.server_address[1] if self.tcp else None

    def ingest_bytes(self, data: bytes, sender: str):
        sender = clean_ip(sender) or sender
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            if line.strip():
                self.engine.ingest(lambda ln, _h, s=sender: parse_remote(ln, s), line, None)

    def run(self):
        if self.udp and self.tcp:
            threading.Thread(target=self.tcp.serve_forever, name="syslog-tcp", daemon=True).start()
            self.udp.serve_forever()
        else:
            (self.udp or self.tcp).serve_forever()

    def stop(self):
        for s in (self.udp, self.tcp):
            if s:
                s.shutdown()
                s.server_close()


# ---------------------------------------------------------------- journald (리눅스)
def _is_windows() -> bool:
    return os.name == "nt"


_JOURNAL_MATCH = re.compile(r"^[\w@.:+\-]{1,128}$")


class JournaldCollector(threading.Thread):
    """`journalctl -f -o json` 을 실행해 systemd 저널을 따라간다.

    커서(__CURSOR)를 파일에 저장해 재시작 때 --after-cursor 로 이어 읽는다.
    journalctl 이 종료되면 지수 백오프로 다시 시작한다.
    """

    def __init__(self, engine, cursor_file: str | None = None, units=None, identifiers=None,
                 journalctl: str = "journalctl", popen=subprocess.Popen, max_backoff: float = 60.0,
                 save_every: int = 50, save_interval: float = 5.0):
        super().__init__(name="journald", daemon=True)
        self.engine, self.cursor_file, self.journalctl = engine, cursor_file, journalctl
        self.popen, self.max_backoff = popen, float(max_backoff)
        self.save_every, self.save_interval = save_every, save_interval
        self.units = [u for u in (units or []) if self._ok(u, "unit")]
        self.identifiers = [i for i in (identifiers or []) if self._ok(i, "identifier")]
        # OpenSSH 9.8 부터 로그인 줄은 sshd-session(9.9 부터 인증은 sshd-auth) 이름으로 기록된다.
        # 설정에 sshd 만 적혀 있어도 이 이름들을 함께 따라가야 로그인 성공·실패를 놓치지 않는다.
        if "sshd" in self.identifiers:
            self.identifiers += [p for p in sorted(SSHD_PROGS) if p not in self.identifiers]
        self.cursor = self.load_cursor()
        self._saved_cursor = self.cursor
        self._stop_ev = threading.Event()
        self.proc = None
        self.restarts = 0

    @staticmethod
    def _ok(v, what) -> bool:
        if isinstance(v, str) and _JOURNAL_MATCH.match(v):
            return True
        log.warning("journald %s 값 무시(허용되지 않는 문자): %r", what, v)
        return False

    def load_cursor(self) -> str | None:
        if not self.cursor_file:
            return None
        try:
            with open(self.cursor_file, encoding="utf-8") as f:
                c = f.read().strip()
            return c if c and len(c) < 1000 and "\n" not in c else None
        except OSError:
            return None

    def save_cursor(self, force: bool = False):
        if not self.cursor_file or not self.cursor or self.cursor == self._saved_cursor:
            return
        try:
            _atomic_write(self.cursor_file, self.cursor)
            self._saved_cursor = self.cursor
        except OSError as e:
            log.warning("journald 커서 저장 실패: %s", e)

    def build_argv(self) -> list[str]:
        argv = [self.journalctl, "-f", "-o", "json", "--no-pager", "--no-tail"]
        if self.cursor:
            argv += ["--after-cursor", self.cursor]
        else:
            argv += ["--since", "now"]
        for u in self.units:
            argv += ["-u", u]
        argv += [f"SYSLOG_IDENTIFIER={i}" for i in self.identifiers]
        return argv

    def consume(self, lines) -> int:
        """journalctl 출력(줄 단위, bytes 또는 str)을 처리한다. 처리한 레코드 수를 돌려준다."""
        n, since, last = 0, 0, time.time()
        for raw in lines:
            if self._stop_ev.is_set():
                break
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                log.debug("journald JSON 파싱 실패: %r", raw[:200])
                continue
            if not isinstance(rec, dict):
                continue
            try:
                ev = parse_journal(rec)
                if ev is not None:
                    self.engine.ingest_event(ev)
            except Exception as e:  # noqa: BLE001
                log.debug("journald 레코드 처리 오류: %s", e)
            c = rec.get("__CURSOR")
            if isinstance(c, str) and c:
                self.cursor = c
            n += 1
            since += 1
            if since >= self.save_every or time.time() - last >= self.save_interval:
                self.save_cursor()
                since, last = 0, time.time()
        self.save_cursor(force=True)
        return n

    def stop(self):
        self._stop_ev.set()
        p = self.proc
        if p is not None:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass

    def run(self):
        if _is_windows():
            log.warning("Windows 에서는 journald 수집기를 쓸 수 없어 끕니다 (winevent 소스를 사용하세요)")
            return
        backoff = min(1.0, self.max_backoff)
        while not self._stop_ev.is_set():
            started = time.time()
            try:
                self.proc = self.popen(self.build_argv(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       stdin=subprocess.DEVNULL, shell=False)
                self.consume(self.proc.stdout)
                rc = self.proc.wait()
                log.warning("journalctl 이 종료되었습니다 (코드 %s) - %.0f초 후 재시작", rc, backoff)
            except FileNotFoundError:
                log.warning("journalctl 을 찾을 수 없습니다 - %.0f초 후 재시도", backoff)
            except Exception as e:  # noqa: BLE001
                log.warning("journald 수집 오류: %s - %.0f초 후 재시작", e, backoff)
            finally:
                self.proc = None
            self.restarts += 1
            if time.time() - started > 60:
                backoff = min(1.0, self.max_backoff)
            if self._stop_ev.wait(backoff):
                break
            backoff = min(backoff * 2, self.max_backoff)


# 수집할 Windows 채널과 이벤트 ID.
# rules/sigma 의 Windows 규칙이 요구하는 (채널, EventID) 를 모두 모은 것이다 (tests/test_win_coverage.py 가 확인).
# 채널이 없거나 꺼져 있으면 조용히 건너뛴다. 양이 많은 것: Sysmon 3/7/10/11/13/22, Security 4624/5145/4662/4663.
# Sysmon 의 양은 tools/sysmon/sels-sysmon.xml 설정으로 줄인다.
DEFAULT_WIN_CHANNELS = {
    "Security": [1100, 1102, 4624, 4625, 4648, 4656, 4657, 4662, 4663, 4672, 4688, 4697, 4698, 4699, 4702, 4704,
                 4719, 4720, 4722, 4724, 4728, 4732, 4738, 4739, 4740, 4742, 4756, 4765, 4768, 4769, 4771, 4776,
                 4781, 4794, 4886, 4887, 5136, 5137, 5140, 5145],
    "System": [104, 7036, 7040, 7045],
    "Microsoft-Windows-Sysmon/Operational": [1, 3, 6, 7, 8, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26],
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117, 1118, 1119, 1121, 5001, 5007, 5010, 5012, 5013],
    "Microsoft-Windows-TaskScheduler/Operational": [200, 201],
    "Microsoft-Windows-WMI-Activity/Operational": [5857, 5861],
    "Microsoft-Windows-Bits-Client/Operational": [59],
    "Microsoft-Windows-DNS-Client/Operational": [3008],
    "Microsoft-Windows-NTLM/Operational": [8001],
    "Microsoft-Windows-CodeIntegrity/Operational": [3033, 3063],
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": [2004, 2097],
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": [1149],
    "Microsoft-Windows-AppLocker/EXE and DLL": [8004],
    "Microsoft-Windows-AppLocker/MSI and Script": [8004],
}
WIN_XPATH_CHUNK = 20      # XPath 한 번에 넣는 EventID 개수 (너무 많으면 Windows 가 쿼리를 거부)
WIN_MAX_EVENTS = 1000     # 한 번에 채널·묶음마다 읽는 최대 개수 (못 읽은 것은 다음 주기에 이어서)


def resolve_win_channels(channels) -> dict:
    """설정값 -> {채널: [EventID]}. 비었거나 'default'/'all' 이면 기본 전체, 이름 목록이면 기본 ID, dict 면 그대로."""
    if not channels or (isinstance(channels, str) and channels.lower() in ("default", "all")):
        return {k: list(v) for k, v in DEFAULT_WIN_CHANNELS.items()}
    if isinstance(channels, dict):
        out = {k: [int(i) for i in v] for k, v in channels.items()}
    else:
        low = {k.lower(): v for k, v in DEFAULT_WIN_CHANNELS.items()}
        out = {c: list(low.get(str(c).lower(), [])) for c in channels}
    return {k: v for k, v in out.items() if v}


PS_TEMPLATE = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = New-Object System.Collections.ArrayList
$max = __MAX__
$channels = ConvertFrom-Json @'
__CHANNELS__
'@
foreach ($c in $channels) {
  $err = $null
  $t = Get-WinEvent -LogName $c.name -MaxEvents 1 -ErrorVariable err
  if (-not $t) {
    $why = ''; $msg = ''
    if ($err -and $err.Count -gt 0) { $why = [string]$err[0].FullyQualifiedErrorId; $msg = [string]$err[0].Exception.Message }
    if ($why -like 'NoMatchingEventsFound*') {
      # 로그가 비어 있다(처음부터 비었거나 지워졌다): 책갈피를 0 으로 돌려 새로 쌓이는 것부터 읽는다
      if ([long]$c.last -ne 0) { [void]$out.Add([pscustomobject]@{Channel=$c.name; Bookmark=[long]0}) }
    } else {
      # 채널이 없거나(Sysmon 미설치) 읽을 권한이 없다: 이유를 알려 주고 건너뛴다
      if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
      [void]$out.Add([pscustomobject]@{Channel=$c.name; Error=(($why + ' ' + $msg) -replace '\s+', ' ')})
    }
    continue
  }
  $topId = [long]$t.RecordId
  $last = [long]$c.last
  if ($last -lt 0) { [void]$out.Add([pscustomobject]@{Channel=$c.name; Bookmark=$topId}); continue }
  # 로그가 지워지면 RecordId 가 1 부터 다시 시작한다. 책갈피가 지금의 마지막 번호보다 크면 처음부터 읽는다.
  if ($topId -lt $last) { $last = 0 }
  # EventID 를 묶음으로 나눠 묻고(쿼리 길이 제한), 오래된 것부터 읽는다(-Oldest).
  # 어떤 묶음이 상한까지 찼으면 그 묶음의 마지막 번호까지만 내보내고 거기를 책갈피로 삼아 빠지는 이벤트가 없게 한다.
  $evs = @(); $cap = [long]::MaxValue
  foreach ($chunk in $c.chunks) {
    $ids = ($chunk | ForEach-Object { "EventID=$_" }) -join ' or '
    $xp = "*[System[($ids) and EventRecordID > $last]]"
    $part = @(Get-WinEvent -LogName $c.name -FilterXPath $xp -MaxEvents $max -Oldest)
    if ($part.Count -ge $max) { $lr = [long]$part[$part.Count - 1].RecordId; if ($lr -lt $cap) { $cap = $lr } }
    $evs += $part
  }
  $mark = $last
  foreach ($e in ($evs | Where-Object { $_.RecordId -le $cap } | Sort-Object RecordId)) {
    $d = @{}
    try {
      $x = [xml]$e.ToXml()
      foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } }
      # 원격 데스크톱(1149)·WMI(5857/5861)·AppLocker(8004)는 값이 UserData 아래에 있다
      if ($x.Event.UserData) {
        foreach ($root in $x.Event.UserData.ChildNodes) {
          foreach ($n in $root.ChildNodes) { if ($n.LocalName -and -not $d.ContainsKey($n.LocalName)) { $d[$n.LocalName] = [string]$n.InnerText } }
        }
      }
    } catch {}
    $m = ''
    if ($d.Count -eq 0) { $m = [string]$e.Message; if ($m.Length -gt 600) { $m = $m.Substring(0, 600) } }
    [void]$out.Add([pscustomobject]@{Channel=$c.name; Id=$e.Id; RecordId=$e.RecordId; Time=$e.TimeCreated.ToString('o');
      Provider=$e.ProviderName; Host=$e.MachineName; Data=$d; Msg=($m -replace '\s+', ' ')})
    if ($e.RecordId -gt $mark) { $mark = [long]$e.RecordId }
  }
  # 고른 EventID 가 없어도 책갈피를 앞으로 옮긴다 (상한에 걸렸으면 그 지점까지만)
  if ($cap -eq [long]::MaxValue) { $mark = [Math]::Max($mark, $topId) }
  if ($mark -ne [long]$c.last) { [void]$out.Add([pscustomobject]@{Channel=$c.name; Bookmark=$mark}) }
}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""


def build_ps_script(channels: dict, bookmark: dict, max_events: int = WIN_MAX_EVENTS) -> str:
    spec = [{"name": c, "last": int(bookmark.get(c, -1)),
             "chunks": [ids[i:i + WIN_XPATH_CHUNK] for i in range(0, len(ids), WIN_XPATH_CHUNK)]}
            for c, ids in channels.items()]
    return PS_TEMPLATE.replace("__CHANNELS__", json.dumps(spec)).replace("__MAX__", str(int(max_events)))


# 수집 스크립트를 PowerShell 에 넘기는 방법: 표준 입력(-Command -).
# 예전에는 -ExecutionPolicy Bypass -EncodedCommand <base64> 로 넘겼는데, 이 명령줄은 공격 도구가 쓰는 모양과
# 같아서 '인코딩된 PowerShell 실행' 룰(win.ps_encoded, Sigma)이 SelS 자신에게 주기마다 걸렸다. 그 경보가
# 같은 계정의 진짜 인코딩 실행까지 한 건으로 묶어 가렸다. 룰에 예외 문자열을 넣으면 공격자가 그 문자열을
# 베껴 룰을 피할 수 있으므로 예외를 두지 않고, 그런 명령줄 자체를 쓰지 않는다.
# 표준 입력으로 넘긴 스크립트에는 실행 정책이 적용되지 않아 Bypass 도 필요 없다.
PS_ARGV = ("powershell", "-NoProfile", "-NonInteractive", "-Command", "-")


def ps_stdin_bytes(script: str) -> bytes:
    """스크립트를 표준 입력으로 보낼 바이트로 바꾼다.

    - 주석 줄과 빈 줄은 뺀다. PowerShell 은 표준 입력을 콘솔 코드 페이지(한국어 Windows 는 CP949)로
      읽으므로 ASCII 만 보내야 글자가 깨지지 않는다. 채널 목록은 JSON 의 \\uXXXX 로 들어가 있어 ASCII 다.
    - 끝에 빈 줄을 붙인다. 표준 입력은 대화형처럼 한 줄씩 읽혀, 여러 줄짜리 블록 뒤에 빈 줄이 있어야
      마지막 문장까지 실행된다 (Windows PowerShell 5.1 에서 확인).
    """
    lines = [ln.rstrip() for ln in script.splitlines()]
    lines = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
    return ("\n".join(lines) + "\n\n").encode("ascii")


def run_ps_script(script: str, timeout: float = 120, run=None):
    """PowerShell 스크립트를 표준 입력으로 실행한다 (명령줄에 스크립트·인코딩 문자열이 남지 않는다)."""
    kw = {}
    if os.name == "nt":   # 서비스·작업 스케줄러로 돌 때 주기마다 콘솔 창이 깜빡이지 않게
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return (run or subprocess.run)(list(PS_ARGV), input=ps_stdin_bytes(script), capture_output=True,
                                   timeout=timeout, shell=False, **kw)


WIN_PS_CHANNEL = "microsoft-windows-powershell/operational"
WIN_FAIL_RETRY = (60.0, 3600.0)   # 읽지 못한 채널을 다시 물어보는 간격(초): 처음, 최대 (실패할 때마다 두 배)
WIN_OWN_SCRIPTS = 8               # 자기 스크립트 블록을 가려내려고 기억하는 '최근에 보낸 스크립트' 수


def _squash(text) -> str:
    return " ".join(str(text or "").split())


class WinEventCollector(threading.Thread):
    """PowerShell Get-WinEvent 로 이벤트 로그를 주기적으로 가져온다 (Security 채널은 관리자 권한 필요).

    - state_path 를 주면 채널별 책갈피(RecordId)를 파일에 저장한다. 서비스가 꺼져 있던 동안 쌓인 이벤트를
      다시 켰을 때 이어서 읽는다. 주지 않으면 예전처럼 메모리에만 두고, 시작할 때 '지금부터' 읽는다.
    - 로그가 지워져 RecordId 가 다시 시작하면 처음부터 읽는다 (스크립트가 확인).
    - 채널이 없거나 권한이 없어 읽지 못하면 한 번 알리고, 그 채널은 천천히(1분 -> 최대 1시간) 다시 물어본다.
    - 스크립트 블록 기록(4104)이 켜진 PC 에서는 이 수집기가 보낸 스크립트도 기록된다. 그 기록은 버린다.
      버리는 기준은 표식 문자열이 아니라 '이 수집기가 방금 실제로 보낸 스크립트의 한 부분과 글자 그대로
      같은가'이다. 공격자가 같은 글자를 실행해도 그것은 이 수집 스크립트의 조각일 뿐이라 숨길 것이 없다.
    """

    def __init__(self, channels, interval: float, engine, state_path: str | None = None):
        super().__init__(name="winevent", daemon=True)
        self.channels = resolve_win_channels(channels)
        self.interval, self.engine = interval, engine
        self.state_path = state_path
        self.bookmark = {c: -1 for c in self.channels}
        self._saved: dict = {}
        self._failed: dict = {}        # 채널 -> [실패 횟수, 다시 물어볼 시각, 마지막으로 알린 시각]
        self._own: list = []           # 최근에 보낸 스크립트 (공백을 정리한 글자)
        self._proc_fail = [0, 0.0, ""]  # PowerShell 실행 자체의 실패: [연속 횟수, 마지막으로 알린 시각, 내용]
        self.dropped_own = 0
        self._load_state()

    # ------------------------------------------------------------ 책갈피 저장
    def _load_state(self):
        if not self.state_path:
            return
        try:
            with open(self.state_path, encoding="utf-8") as f:
                v = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            log.warning("이벤트 로그 책갈피 파일을 읽지 못해 지금부터 읽습니다 %s: %s", self.state_path, e)
            return
        marks = v.get("bookmarks") if isinstance(v, dict) else None
        if not isinstance(marks, dict):
            return
        for ch in self.channels:
            n = marks.get(ch)
            if isinstance(n, int) and not isinstance(n, bool) and n >= 0:
                self.bookmark[ch] = n
        self._saved = dict(self.bookmark)

    def _save_state(self):
        if not self.state_path or self.bookmark == self._saved:
            return
        marks = {c: int(n) for c, n in self.bookmark.items() if n >= 0}
        try:
            _atomic_write(self.state_path, json.dumps({"bookmarks": marks}, ensure_ascii=False, indent=1))
            self._saved = dict(self.bookmark)
        except OSError as e:
            log.warning("이벤트 로그 책갈피 저장 실패 %s: %s", self.state_path, e)

    # ------------------------------------------------------------ 조회
    def _due_channels(self, now: float) -> dict:
        return {c: ids for c, ids in self.channels.items()
                if c not in self._failed or now >= self._failed[c][1]}

    def poll(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        chans = self._due_channels(now)
        if not chans:
            return []
        script = build_ps_script(chans, self.bookmark)
        self._own.append(_squash(ps_stdin_bytes(script).decode("ascii")))
        del self._own[:-WIN_OWN_SCRIPTS]
        p = run_ps_script(script)
        out = getattr(p, "stdout", b"")
        txt = (out if isinstance(out, (bytes, bytearray)) else b"").decode("utf-8", errors="replace")
        txt = txt.strip().lstrip("﻿")
        rc = getattr(p, "returncode", 0)
        err = getattr(p, "stderr", b"")
        err = _squash(err.decode("utf-8", errors="replace") if isinstance(err, (bytes, bytearray)) else "")
        if (isinstance(rc, int) and not isinstance(rc, bool) and rc != 0) or err:
            self._note_proc_failure(rc, err, now)
        else:
            self._proc_fail[0] = 0
        if not txt:
            return []
        v = json.loads(txt)
        return v if isinstance(v, list) else [v]

    def _note_proc_failure(self, rc, err: str, now: float):
        """PowerShell 이 오류 코드나 오류 글을 냈다. 같은 내용은 1시간에 한 번만 알린다."""
        st = self._proc_fail
        st[0] += 1
        what = f"코드 {rc} {err[:300]}".strip()
        if what != st[2] or now - st[1] >= WIN_FAIL_RETRY[1]:
            st[1], st[2] = now, what
            log.warning("이벤트 로그를 읽는 PowerShell 이 오류를 냈습니다 (%s). 이벤트가 빠질 수 있습니다", what)

    def _note_channel_failure(self, ch: str, why: str, now: float):
        st = self._failed.get(ch)
        if st is None:
            st = self._failed[ch] = [0, 0.0, 0.0]
        st[0] += 1
        wait = min(WIN_FAIL_RETRY[0] * (2 ** min(st[0] - 1, 10)), WIN_FAIL_RETRY[1])
        st[1] = now + wait
        if st[0] == 1 or now - st[2] >= WIN_FAIL_RETRY[1]:
            st[2] = now
            log.warning("이벤트 로그 채널 '%s' 을 읽지 못했습니다 (%s). 이 채널의 탐지는 되지 않으며 %d초 뒤 다시 "
                        "확인합니다 (채널이 없으면 정상, 권한 문제면 관리자 권한으로 실행하세요)",
                        ch, _squash(why)[:300] or "이유 없음", int(wait))

    def is_own_script(self, rec: dict) -> bool:
        """이 수집기가 보낸 스크립트가 스크립트 블록 기록(4104)으로 되돌아온 것인지."""
        if str(rec.get("Channel") or "").lower() != WIN_PS_CHANNEL or rec.get("Id") != 4104:
            return False
        d = rec.get("Data")
        if not isinstance(d, dict) or d.get("Path"):   # 표준 입력으로 넘긴 스크립트에는 파일 경로가 없다
            return False
        text = _squash(d.get("ScriptBlockText"))
        return bool(text) and any(text in own for own in self._own)

    def handle(self, records, now: float | None = None) -> dict:
        """조회 결과를 엔진에 넣고 책갈피를 옮긴다. 반환: 채널별로 받은 이벤트 수."""
        now = time.time() if now is None else now
        per_channel: dict = {}
        answered = set()
        for rec in records:
            if not isinstance(rec, dict):
                continue
            ch = rec.get("Channel")
            if ch not in self.bookmark:
                continue
            if "Error" in rec:
                self._note_channel_failure(ch, str(rec.get("Error") or ""), now)
                continue
            answered.add(ch)
            if "Bookmark" in rec:
                # 스크립트가 정한 값이 기준이다 (로그가 지워졌으면 더 작은 값으로 돌아간다)
                self.bookmark[ch] = int(rec["Bookmark"] or 0)
                continue
            rid = int(rec.get("RecordId") or 0)
            if rid > self.bookmark[ch]:
                self.bookmark[ch] = rid
            per_channel[ch] = per_channel.get(ch, 0) + 1
            if self.is_own_script(rec):
                self.dropped_own += 1
                continue
            self.engine.ingest_event(parse_winevent(rec))
        for ch in answered:
            if self._failed.pop(ch, None):
                log.info("이벤트 로그 채널 '%s' 을 다시 읽기 시작했습니다", ch)
        self._save_state()
        return per_channel

    def step(self) -> dict:
        return self.handle(self.poll())

    def run(self):
        if os.name != "nt":
            log.warning("Windows 가 아니므로 이벤트 로그 수집기를 끕니다")
            return
        while True:
            per_channel: dict = {}
            try:
                per_channel = self.step()
            except Exception as e:  # noqa: BLE001
                log.warning("Windows 이벤트 수집 오류: %s", e)
                self._proc_fail[0] += 1
            # 한 채널이 한도(500건)를 꽉 채웠으면 밀린 것이 더 있으므로 쉬지 않고 이어서 읽는다
            if any(n >= 500 for n in per_channel.values()):
                continue
            # PowerShell 실행이 연달아 실패하면 간격을 늘린다 (최대 5분)
            time.sleep(min(self.interval * (2 ** min(self._proc_fail[0], 6)), max(self.interval, 300.0)))


def _data_dir(cfg: dict) -> str:
    return os.path.dirname(cfg.get("database") or os.path.join("data", "sels.db")) or "."


def start_collectors(cfg: dict, engine) -> list:
    started = []
    coll = cfg.get("collect") or {}
    tail_state = None
    for s in cfg.get("sources") or []:
        if not s.get("enabled", True):
            continue
        t = s.get("type")
        try:
            if t == "file":
                if tail_state is None:
                    tail_state = TailState(coll.get("state_file") or os.path.join(_data_dir(cfg), "tail_state.json"))
                th = FileTailer(s["path"], s.get("kind", "auth"), engine, s.get("host"),
                                bool(s.get("from_start", False)), float(s.get("interval", 1.0)),
                                start_at=s.get("start_at"), state=tail_state if s.get("persist", True) else None)
            elif t == "syslog":
                protos = s.get("protocols") or (["udp", "tcp"] if s.get("tcp") else ["udp"])
                th = SyslogServer(s.get("host", "0.0.0.0"), int(s.get("port", 5514)), engine,
                                  protocols=protos, tcp_port=s.get("tcp_port"),
                                  allow=s.get("allow") or s.get("allowed_senders"),
                                  max_message=int(s.get("max_message", 65536)),
                                  max_connections=int(s.get("max_connections", 50)),
                                  idle_timeout=float(s.get("idle_timeout", 300)))
            elif t == "journald":
                th = JournaldCollector(engine, s.get("cursor_file") or os.path.join(_data_dir(cfg), "journald.cursor"),
                                       units=s.get("units"), identifiers=s.get("identifiers"),
                                       journalctl=s.get("journalctl", "journalctl"))
            elif t == "winevent":
                # 책갈피를 저장해 꺼져 있던 동안의 이벤트를 이어서 읽는다 (persist: false 면 예전처럼 지금부터)
                wstate = s.get("state_file") or os.path.join(_data_dir(cfg), "winevent_state.json")
                th = WinEventCollector(s.get("channels"), float(s.get("interval", 10)), engine,
                                       state_path=wstate if s.get("persist", True) else None)
            elif t == "docker":
                from .containers import start_docker_collector
                th = start_docker_collector(s, engine)
                started.append(th.name)
                log.info("수집기 시작: %s", th.name)
                continue
            else:
                log.warning("알 수 없는 소스 type: %s", t)
                continue
            th.start()
            started.append(th.name)
            log.info("수집기 시작: %s", th.name)
        except Exception as e:  # noqa: BLE001
            log.error("수집기 시작 실패 %s: %s", s, e)
    return started
