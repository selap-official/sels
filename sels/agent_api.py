"""원격 서버 에이전트 API.

여러 대의 리눅스/윈도우 서버에 설치한 경량 에이전트(agent/sels_agent.py)가
로그를 이 서버로 보내고, IPS 차단 명령을 받아 각 서버의 방화벽에 적용한다.

프로토콜 요약
- 등록: POST /api/agent/enroll {enroll_token, hostname, os, version} -> {agent_id, secret}
  등록 토큰은 1회용이며 DB 에는 SHA-256 해시로만 저장된다.
- 이후 모든 요청은 서명된다. 헤더 X-Agent-Id, X-Timestamp(유닉스 초), X-Nonce,
  X-Signature = hex(HMAC-SHA256(secret, "METHOD|/api/agent/...|timestamp|nonce|sha256hex(body)"))
  시각 오차 ±clock_skew(기본 300초), nonce 재사용(재전송 공격) 거부.
- 명령은 서버도 같은 secret 으로 서명한다:
  sig = hex(HMAC-SHA256(secret, "cmd|" + canonical_json(cmd)))  (sort_keys, 공백 없음, ASCII)
  cmd = {id, agent_id, type, created, expires, ...종류별 값}  (시각은 정수 초)
    block_ip / unblock_ip : ip, minutes, reason
    isolate_host          : minutes(기본 240, 최대 7일), reason, allow(격리 중에도 허용할 좁은 대역)
    unisolate_host        : reason
    kill_process          : pid 또는 image(실행 파일 전체 경로), reason
- 풀(pull) 모드: 에이전트가 서버로 나올 수 없는 망이면 서버가 에이전트의 HTTPS 수신기에 접속한다.
  에이전트 인증서 SHA-256 지문을 고정(pinning)하고, 요청은 서버가 sign_request(secret, "SRV", ...),
  응답은 에이전트가 sign_request(secret, "AGT", ..., 요청 nonce, 응답 본문) 으로 서명한다.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import ntpath
import posixpath
import re
import secrets
import ssl
import threading
import time
import uuid
import zlib
from collections import defaultdict
from urllib.parse import urlparse

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .firewall import validate_ip, validate_target
from .responder import clean_hostname, host_key, legacy_hostname
from . import containers
from .parsers import classify_syslog, make_parser, parse_winevent

log = logging.getLogger("sels.agents")

# agents.secret 은 평문으로 저장한다. 요청·명령 서명(HMAC)의 키라서 서버가 원문을 알아야 하고, 해시로는 바꿀 수 없다.
# 그래서 이 DB 파일과 그 사본을 읽을 수 있는 사람은 에이전트 명령(차단·격리·프로세스 종료)을 위조할 수 있다.
#  - DB(data/sels.db): data 폴더는 소유자만 읽게 둔다 (리눅스 0600/0700, Windows 는 설치 스크립트가 권한 제한).
#  - 자동 백업(backup.py): sels.db 를 통째로 넣으므로 백업 zip 에도 이 키가 들어간다. 백업 파일은 0600 으로 만들고
#    (backup.py 의 _make), backup.copy_to 로 복사한 사본은 그 폴더의 권한을 따른다. 복사 위치(NAS·공유 폴더)도
#    관리자만 읽을 수 있게 해야 한다. 백업이 유출됐다면 에이전트를 지우고 다시 등록해 키를 바꾼다.
SCHEMA = """
CREATE TABLE IF NOT EXISTS agents(
  id TEXT PRIMARY KEY, hostname TEXT, os TEXT, secret TEXT, created REAL, last_seen REAL,
  last_ip TEXT, version TEXT, disabled INTEGER DEFAULT 0, info TEXT
);
CREATE TABLE IF NOT EXISTS agent_commands(
  id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT, type TEXT, payload TEXT, created REAL,
  expires REAL, status TEXT DEFAULT 'pending', result TEXT, signature TEXT, updated REAL
);
CREATE INDEX IF NOT EXISTS idx_agent_cmd ON agent_commands(agent_id, status);
CREATE TABLE IF NOT EXISTS agent_nonces(
  agent_id TEXT, nonce TEXT, ts REAL, PRIMARY KEY(agent_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_agent_nonces_ts ON agent_nonces(ts);
CREATE INDEX IF NOT EXISTS idx_agent_cmd_created ON agent_commands(created);
CREATE TABLE IF NOT EXISTS agent_enroll_tokens(
  id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT UNIQUE, created REAL, expires REAL,
  used REAL, used_by TEXT, revoked INTEGER DEFAULT 0, note TEXT
);
"""

COMMAND_TYPES = ("block_ip", "unblock_ip", "isolate_host", "unisolate_host", "kill_process")
# 에이전트의 FILE_KINDS(web, auth, syslog, firewall, suricata, auditd, k8s)를 모두 받아야 한다.
# 여기에 없는 종류는 배치에서 조용히 거절되어 그 로그의 탐지가 통째로 빠진다.
LINE_KINDS = ("web", "auth", "syslog", "linux", "firewall", "suricata", "auditd", "k8s", "auto")
API_PREFIX = "/api/agent/"
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
SIG_RE = re.compile(r"^[0-9a-f]{64}$")
AGENT_ID_RE = re.compile(r"^ag-[0-9a-f]{16}$")
MAX_MINUTES = 525600  # 1년
DEFAULT_ISOLATE_MINUTES = 240
MAX_ISOLATE_MINUTES = 7 * 1440
PULL_PATH = "/sels/v1/exchange"
FP_RE = re.compile(r"^[0-9A-F]{64}$")
# 에이전트와 같은 목록: 종료하면 시스템이 멈추거나 원격 접속·감시가 끊기는 프로세스 (소문자, .exe 제외)
CRITICAL_PROCESSES = frozenset({
    "system", "idle", "registry", "secure system", "memory compression", "smss", "csrss", "wininit", "winlogon",
    "services", "lsass", "lsaiso", "svchost", "fontdrvhost", "dwm", "msmpeng", "nissrv", "sense", "mssense",
    "termservice", "spoolsv", "init", "systemd", "kthreadd", "systemd-journald", "systemd-logind",
    "systemd-udevd", "systemd-networkd", "systemd-resolved", "dbus-daemon", "dbus-broker", "sshd", "auditd",
    "rsyslogd", "journald", "containerd", "dockerd", "networkmanager", "polkitd", "agetty", "login",
})
PROTECTED_PIDS = frozenset({0, 1, 2, 4})


# ---------------------------------------------------------------- 서명 (에이전트와 동일한 규칙)
def body_hash(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def sign_request(secret: str, method: str, path: str, ts, nonce: str, body: bytes) -> str:
    msg = "|".join([method.upper(), path, str(ts), nonce, body_hash(body)]).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign_command(secret: str, cmd: dict) -> str:
    return hmac.new(secret.encode(), b"cmd|" + canonical_json(cmd).encode(), hashlib.sha256).hexdigest()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _clean_hostname(v) -> str:
    """등록할 서버 이름을 다듬는다. 한글 등 영문이 아닌 글자·숫자도 그대로 둔다 (responder.clean_hostname).

    예전에는 영문·숫자가 아닌 글자를 모두 '_' 로 바꿔, 이름이 다른 서버가 같은 이름으로 저장되었다.
    """
    return clean_hostname(v)


def _short(v, n: int) -> str:
    return str(v if v is not None else "")[:n]


def _proc_key(name: str) -> str:
    n = ntpath.basename(posixpath.basename(str(name or ""))).strip().lower()
    return n[:-4] if n.endswith(".exe") else n


def validate_kill(pid=None, image=None) -> dict:
    """kill_process 대상 검증. 반환 {pid?, image?}. 문제 있으면 ValueError."""
    out = {}
    if pid not in (None, ""):
        if isinstance(pid, bool):
            raise ValueError("PID 형식 오류")
        try:
            pid = int(pid)
        except (TypeError, ValueError) as e:
            raise ValueError("PID 는 정수여야 합니다") from e
        if pid in PROTECTED_PIDS or pid < 0 or pid > 2 ** 31:
            raise ValueError(f"PID {pid} 는 시스템 핵심 프로세스라 종료할 수 없습니다")
        out["pid"] = pid
    if image not in (None, ""):
        if not isinstance(image, str) or len(image) > 1024 or any(c in image for c in "\r\n\0"):
            raise ValueError("실행 파일 경로 형식 오류")
        image = image.strip()
        if not (image.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", image)):
            raise ValueError("실행 파일은 전체 경로로 지정하세요 (예: /tmp/x 또는 C:\\Users\\Public\\x.exe)")
        if _proc_key(image) in CRITICAL_PROCESSES:
            raise ValueError(f"{_proc_key(image)} 는 시스템 핵심 프로세스라 종료할 수 없습니다")
        out["image"] = image
    if not out:
        raise ValueError("pid 또는 image(실행 파일 전체 경로)가 필요합니다")
    return out


def validate_allow(items) -> list[str]:
    """격리 예외 대역 검증 (IPv4 /16, IPv6 /48 보다 넓으면 거부)."""
    out = []
    for it in items or []:
        net = ipaddress.ip_network(str(it).strip(), strict=False)
        if net.prefixlen < (16 if net.version == 4 else 48):
            raise ValueError(f"격리 예외 대역이 너무 넓습니다: {net}")
        if str(net) not in out:
            out.append(str(net))
    return out


def normalize_fingerprint(fp) -> str:
    h = re.sub(r"[\s:]", "", str(fp or "")).upper()
    if not FP_RE.match(h):
        raise ValueError("인증서 지문은 SHA-256 16진수 64자리여야 합니다 (예: AB:CD:...)")
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


def normalize_pull_url(url) -> str:
    u = urlparse(str(url or "").strip())
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError("풀 주소는 https://호스트:포트 형식이어야 합니다")
    if u.path not in ("", "/"):
        raise ValueError("풀 주소에는 경로를 넣지 마세요 (https://호스트:포트)")
    try:
        port = u.port or 8788
    except ValueError as e:
        raise ValueError("포트 형식 오류") from e
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    return f"https://{host}:{port}"


class PinError(Exception):
    pass


def pinned_post(url: str, fingerprint: str, path: str, headers: dict, body: bytes, timeout: float = 60,
                limit: int = 8 * 1024 * 1024) -> tuple:
    """인증서 지문을 고정한 HTTPS POST. 반환 (상태, 헤더 dict(소문자 키), 본문). 지문이 다르면 PinError."""
    u = urlparse(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # CA 검증 대신 아래에서 인증서 지문을 정확히 비교한다
    conn = http.client.HTTPSConnection(u.hostname, u.port or 8788, context=ctx, timeout=timeout)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        h = hashlib.sha256(der or b"").hexdigest().upper()
        got = ":".join(h[i:i + 2] for i in range(0, 64, 2))
        if not der or not hmac.compare_digest(got, fingerprint):
            raise PinError(f"인증서 지문 불일치 (받은 값 {got})")
        conn.request("POST", path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read(limit + 1)
        if len(data) > limit:
            raise ValueError("응답이 너무 큽니다")
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data
    finally:
        conn.close()


# ---------------------------------------------------------------- 저장소
class AgentRegistry:
    """에이전트, 등록 토큰, 명령 큐, nonce 를 SQLite 에 저장한다.

    conn 은 check_same_thread=False 로 연 연결, lock 은 같은 연결을 쓰는 다른 코드와 공유하는 락
    (예: AgentRegistry(storage.db, storage.lock)).
    """

    def __init__(self, conn, lock=None, responder=None, cfg: dict | None = None):
        self.db = conn
        self.lock = lock or threading.RLock()
        self.responder = responder
        c = (cfg or {}).get("agents") or {}
        self.command_ttl = int(c.get("command_ttl", 3600))
        self.clock_skew = int(c.get("clock_skew", 300))
        self.offline_after = int(c.get("offline_after", 180))
        self.pull_interval = float(c.get("pull_interval", 10))
        self.pull_timeout = float(c.get("pull_timeout", 60))
        self.isolation_allow = validate_allow(c.get("isolation_allow") or [])
        self._last_purge = 0.0
        # make_router 가 채움: 풀 모드로 받은 이벤트·상태를 푸시 모드와 같은 경로로 처리
        self.ingest_fn = None
        self.heartbeat_fn = None
        self._pull_state: dict = {}
        self._puller = None
        self._pull_stop = threading.Event()
        with self.lock:
            self.db.executescript(SCHEMA)
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(agents)").fetchall()}
            for col in ("pull_url", "pull_fp"):
                if col not in cols:
                    self.db.execute(f"ALTER TABLE agents ADD COLUMN {col} TEXT")
            self.db.commit()

    # -------------------------------------------------------- 내부 SQL 도우미
    def _q(self, sql, args=()) -> list[dict]:
        with self.lock:
            cur = self.db.execute(sql, args)
            cols = [d[0] for d in cur.description] if cur.description else []
            return [dict(zip(cols, tuple(r))) for r in cur.fetchall()]

    def _x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    # -------------------------------------------------------- 등록 토큰
    def create_enroll_token(self, ttl: int = 86400, note: str = "") -> dict:
        """1회용 등록 토큰을 만든다. 원문 토큰은 이 반환값에서만 볼 수 있다(DB 에는 해시만 저장)."""
        ttl = max(60, min(int(ttl), 30 * 86400))
        token = "lse_" + secrets.token_urlsafe(24)
        now = time.time()
        cur = self._x("INSERT INTO agent_enroll_tokens(token_hash,created,expires,note) VALUES(?,?,?,?)",
                      (_hash_token(token), now, now + ttl, _short(note, 200)))
        return {"id": cur.lastrowid, "token": token, "expires": now + ttl}

    def list_enroll_tokens(self) -> list[dict]:
        now = time.time()
        rows = self._q("SELECT id,created,expires,used,used_by,revoked,note FROM agent_enroll_tokens "
                       "ORDER BY id DESC LIMIT 200")
        for r in rows:
            r["revoked"] = bool(r["revoked"])
            r["state"] = ("revoked" if r["revoked"] else "used" if r["used"] else
                          "expired" if r["expires"] < now else "valid")
        return rows

    def revoke_enroll_token(self, token_id: int) -> bool:
        return self._x("UPDATE agent_enroll_tokens SET revoked=1 WHERE id=? AND used IS NULL",
                       (int(token_id),)).rowcount == 1

    def enroll(self, token: str, hostname: str, os_name: str = "", version: str = "",
               ip: str | None = None) -> dict:
        if not isinstance(token, str) or not token or len(token) > 200:
            raise PermissionError("등록 토큰이 올바르지 않습니다")
        now = time.time()
        agent_id = "ag-" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        hostname = _clean_hostname(hostname)
        with self.lock:
            cur = self.db.execute(
                "UPDATE agent_enroll_tokens SET used=?, used_by=? "
                "WHERE token_hash=? AND used IS NULL AND revoked=0 AND expires>?",
                (now, agent_id, _hash_token(token), now))
            if cur.rowcount != 1:
                self.db.commit()
                raise PermissionError("등록 토큰이 유효하지 않거나 이미 사용/만료/취소되었습니다")
            self.db.execute("INSERT INTO agents(id,hostname,os,secret,created,last_seen,last_ip,version,disabled,info)"
                            " VALUES(?,?,?,?,?,?,?,?,0,'{}')",
                            (agent_id, hostname, _short(os_name, 200), secret, now, now, ip, _short(version, 40)))
            self.db.commit()
        log.warning("에이전트 등록: %s (%s, %s) from %s", agent_id, hostname, os_name, ip)
        return {"agent_id": agent_id, "secret": secret, "hostname": hostname}

    # -------------------------------------------------------- 에이전트
    def get_agent(self, agent_id: str) -> dict | None:
        if not isinstance(agent_id, str) or not AGENT_ID_RE.match(agent_id):
            return None
        rows = self._q("SELECT * FROM agents WHERE id=?", (agent_id,))
        return rows[0] if rows else None

    def touch(self, agent_id: str, ip: str | None = None, version: str | None = None,
              os_name: str | None = None, info: dict | None = None):
        sets, args = ["last_seen=?"], [time.time()]
        if ip:
            sets.append("last_ip=?")
            args.append(ip)
        if version:
            sets.append("version=?")
            args.append(_short(version, 40))
        if os_name:
            sets.append("os=?")
            args.append(_short(os_name, 200))
        if info is not None:
            sets.append("info=?")
            args.append(json.dumps(info, ensure_ascii=False)[:4000])
        self._x(f"UPDATE agents SET {', '.join(sets)} WHERE id=?", (*args, agent_id))

    def check_nonce(self, agent_id: str, nonce: str) -> bool:
        """처음 보는 nonce 면 기록하고 True, 재사용이면 False."""
        now = time.time()
        with self.lock:
            if now - self._last_purge > 60:
                self.db.execute("DELETE FROM agent_nonces WHERE ts<?", (now - 2 * self.clock_skew - 60,))
                self._last_purge = now
            cur = self.db.execute("INSERT OR IGNORE INTO agent_nonces(agent_id,nonce,ts) VALUES(?,?,?)",
                                  (agent_id, nonce, now))
            self.db.commit()
            return cur.rowcount == 1

    def list_agents(self) -> list[dict]:
        now = time.time()
        rows = self._q("SELECT id,hostname,os,created,last_seen,last_ip,version,disabled,info,pull_url,pull_fp "
                       "FROM agents ORDER BY hostname")
        for r in rows:
            r["disabled"] = bool(r["disabled"])
            try:
                r["info"] = json.loads(r.get("info") or "{}")
            except ValueError:
                r["info"] = {}
            r["online"] = bool(r["last_seen"]) and now - r["last_seen"] < self.offline_after
            r["mode"] = "pull" if r.get("pull_url") else "push"
            r["isolated"] = bool(r["info"].get("isolated"))
        return rows

    def set_disabled(self, agent_id: str, disabled: bool) -> bool:
        return self._x("UPDATE agents SET disabled=? WHERE id=?", (int(bool(disabled)), agent_id)).rowcount == 1

    def delete_agent(self, agent_id: str) -> bool:
        with self.lock:
            n = self.db.execute("DELETE FROM agents WHERE id=?", (agent_id,)).rowcount
            self.db.execute("DELETE FROM agent_commands WHERE agent_id=?", (agent_id,))
            self.db.execute("DELETE FROM agent_nonces WHERE agent_id=?", (agent_id,))
            self.db.commit()
        return n == 1

    # -------------------------------------------------------- 명령
    def _validate_ip(self, ip, for_block: bool) -> str:
        if not isinstance(ip, str):
            raise ValueError("IP 주소 하나만 지정할 수 있습니다")
        if "/" in ip:
            # 대역은 /64 이상으로 좁은 IPv6 만 (서버가 IPv6 공격 주소를 /64 로 막을 때 에이전트에도 같은 대역을 보낸다)
            try:
                target = validate_target(ip)
            except ValueError as e:
                raise ValueError(f"IP 주소 하나만 지정할 수 있습니다 (IPv6 는 /64 이상 좁은 대역 가능): {e}") from e
            if for_block and self.responder is not None and "/" in target:
                target = self.responder.check_target(target)  # 화이트리스트와 겹치면 ValueError
            if "/" in target:
                net = ipaddress.ip_network(target)
                if for_block and (net.is_loopback or net.is_link_local or net.is_unspecified or net.is_multicast):
                    raise ValueError(f"{net} 는 차단 대상이 될 수 없는 대역입니다")
                return target
            ip = target
        ip = validate_ip(ip)  # 정규화(IPv4 매핑 주소 포함) 먼저, 그다음 화이트리스트
        if for_block and self.responder is not None:
            ip = self.responder.check_ip(ip)  # 화이트리스트/형식 검사 (ValueError)
        addr = ipaddress.ip_address(ip)
        # 해제 명령은 형식만 본다. 차단한 뒤 화이트리스트에 넣은 주소도 풀 수 있어야 한다.
        if for_block and (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast):
            raise ValueError(f"{addr} 는 차단 대상이 될 수 없는 주소입니다")
        return str(addr)

    def _command_body(self, type: str, payload: dict) -> dict:
        reason = _short(payload.get("reason") or "", 200)
        if type in ("block_ip", "unblock_ip"):
            ip = self._validate_ip(payload.get("ip"), for_block=(type == "block_ip"))
            try:
                minutes = int(payload.get("minutes") if payload.get("minutes") is not None
                              else getattr(self.responder, "minutes", 60))
            except (TypeError, ValueError) as e:
                raise ValueError("minutes 는 정수여야 합니다") from e
            body = {"ip": ip, "minutes": max(0, min(minutes, MAX_MINUTES)), "reason": reason}
            # ips.block_outbound: 에이전트도 그 주소로 나가는 연결을 함께 막게 한다 (모르는 값은 옛 에이전트가 무시)
            if type == "block_ip" and (payload.get("outbound") is True or (
                    payload.get("outbound") is None
                    and getattr(getattr(self.responder, "fw", None), "outbound", False) is True)):
                body["outbound"] = True
            return body
        if type == "isolate_host":
            try:
                m = payload.get("minutes")
                minutes = int(m) if m not in (None, "", 0) else DEFAULT_ISOLATE_MINUTES
            except (TypeError, ValueError) as e:
                raise ValueError("minutes 는 정수여야 합니다") from e
            if minutes < 1 or minutes > MAX_ISOLATE_MINUTES:
                raise ValueError(f"격리 기간은 1~{MAX_ISOLATE_MINUTES}분 입니다 (무기한 격리 없음)")
            return {"minutes": minutes, "reason": reason,
                    "allow": validate_allow(list(self.isolation_allow) + list(payload.get("allow") or []))}
        if type == "unisolate_host":
            return {"reason": reason}
        if type == "kill_process":
            return {**validate_kill(payload.get("pid"), payload.get("image")), "reason": reason}
        raise ValueError(f"지원하지 않는 명령입니다: {type!r}")

    def queue_command(self, agent_id: str, type: str, payload: dict | None = None,
                      ttl: int | None = None) -> dict:
        """명령을 큐에 넣는다 (COMMAND_TYPES). 검증 실패 시 ValueError."""
        if type not in COMMAND_TYPES:
            raise ValueError(f"지원하지 않는 명령입니다: {type!r} ({', '.join(COMMAND_TYPES)} 만 가능)")
        body = self._command_body(type, payload or {})
        agent = self.get_agent(agent_id)
        if not agent:
            raise ValueError("존재하지 않는 에이전트입니다")
        if agent["disabled"]:
            raise ValueError("비활성화된 에이전트입니다")
        now = int(time.time())
        expires = now + int(ttl if ttl is not None else self.command_ttl)
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO agent_commands(agent_id,type,payload,created,expires,status,updated) "
                "VALUES(?,?,?,?,?,'pending',?)",
                (agent_id, type, json.dumps(body, ensure_ascii=False), now, expires, now))
            cmd_id = cur.lastrowid
            cmd = self._cmd_dict(cmd_id, agent_id, type, body, now, expires)
            sig = sign_command(agent["secret"], cmd)
            self.db.execute("UPDATE agent_commands SET signature=? WHERE id=?", (sig, cmd_id))
            self.db.commit()
        return {"id": cmd_id, "agent_id": agent_id, "type": type, **body, "expires": expires}

    @staticmethod
    def _cmd_dict(cmd_id, agent_id, type_, body: dict, created, expires) -> dict:
        return {**body, "id": int(cmd_id), "agent_id": agent_id, "type": type_,
                "created": int(created), "expires": int(expires)}

    def pending_commands(self, agent_id: str, limit: int = 50) -> list[dict]:
        now = time.time()
        with self.lock:
            self.db.execute("UPDATE agent_commands SET status='expired', updated=? "
                            "WHERE agent_id=? AND status IN ('pending','sent') AND expires<?", (now, agent_id, now))
            self.db.commit()
        rows = self._q("SELECT * FROM agent_commands WHERE agent_id=? AND status IN ('pending','sent') "
                       "ORDER BY id LIMIT ?", (agent_id, limit))
        out = []
        for r in rows:
            body = json.loads(r["payload"])
            out.append({"cmd": self._cmd_dict(r["id"], agent_id, r["type"], body, r["created"], r["expires"]),
                        "sig": r["signature"]})
        if rows:
            ids = [r["id"] for r in rows]
            self._x(f"UPDATE agent_commands SET status='sent', updated=? WHERE status='pending' AND id IN "
                    f"({','.join('?' * len(ids))})", (now, *ids))
        return out

    def set_command_result(self, agent_id: str, cmd_id: int, ok: bool, message: str) -> bool:
        return self._x("UPDATE agent_commands SET status=?, result=?, updated=? "
                       "WHERE id=? AND agent_id=? AND status IN ('pending','sent')",
                       ("done" if ok else "failed", _short(message, 500), time.time(), int(cmd_id),
                        agent_id)).rowcount == 1

    def list_commands(self, agent_id: str | None = None, limit: int = 200) -> list[dict]:
        sql = ("SELECT c.id,c.agent_id,a.hostname,c.type,c.payload,c.created,c.expires,c.status,c.result,c.updated "
               "FROM agent_commands c LEFT JOIN agents a ON a.id=c.agent_id")
        args: list = []
        if agent_id:
            sql += " WHERE c.agent_id=?"
            args.append(agent_id)
        sql += " ORDER BY c.id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        rows = self._q(sql, args)
        for r in rows:
            r.update(json.loads(r.pop("payload") or "{}"))
        return rows

    def _broadcast(self, type_: str, ip: str, reason: str, minutes) -> dict:
        res = {"queued": 0, "agents": [], "errors": []}
        for a in self._q("SELECT id,hostname FROM agents WHERE disabled=0"):
            try:
                self.queue_command(a["id"], type_, {"ip": ip, "minutes": minutes, "reason": reason})
                res["queued"] += 1
                res["agents"].append(a["hostname"])
            except ValueError as e:
                res["errors"].append(f"{a['hostname']}: {e}")
        return res

    def remote_block(self, ip: str, reason: str = "", minutes: int | None = None) -> dict:
        """활성화된 모든 에이전트에 block_ip 를 보낸다. 반환: {queued, agents, errors}"""
        return self._broadcast("block_ip", ip, reason, minutes)

    def remote_unblock(self, ip: str, reason: str = "") -> dict:
        return self._broadcast("unblock_ip", ip, reason, 0)

    # -------------------------------------------------------- 풀(pull) 모드
    def register_pull_agent(self, hostname: str, url: str, fingerprint: str, os_name: str = "") -> dict:
        """서버로 나올 수 없는 에이전트를 관리 화면에서 직접 등록. secret 은 이 반환값에서만 볼 수 있다."""
        url, fp = normalize_pull_url(url), normalize_fingerprint(fingerprint)
        agent_id, secret = "ag-" + secrets.token_hex(8), secrets.token_urlsafe(32)
        hostname = _clean_hostname(hostname)
        self._x("INSERT INTO agents(id,hostname,os,secret,created,last_seen,last_ip,version,disabled,info,pull_url,"
                "pull_fp) VALUES(?,?,?,?,?,NULL,NULL,'',0,'{}',?,?)",
                (agent_id, hostname, _short(os_name, 200), secret, time.time(), url, fp))
        log.warning("풀 모드 에이전트 등록: %s (%s) %s", agent_id, hostname, url)
        self.start_puller()
        return {"agent_id": agent_id, "secret": secret, "hostname": hostname, "pull_url": url, "pull_fp": fp}

    def set_pull(self, agent_id: str, url: str | None, fingerprint: str | None = None) -> bool:
        """풀 주소·지문 설정. url 이 비면 풀 모드 해제(푸시 모드로)."""
        if not self.get_agent(agent_id):
            return False
        if not url:
            self._x("UPDATE agents SET pull_url=NULL, pull_fp=NULL WHERE id=?", (agent_id,))
            self._pull_state.pop(agent_id, None)
            return True
        self._x("UPDATE agents SET pull_url=?, pull_fp=? WHERE id=?",
                (normalize_pull_url(url), normalize_fingerprint(fingerprint), agent_id))
        self.start_puller()
        return True

    def pull_agents(self) -> list[dict]:
        return self._q("SELECT * FROM agents WHERE pull_url IS NOT NULL AND pull_url!='' AND disabled=0")

    def pull_once(self, agent: dict) -> dict:
        """에이전트 하나와 교환: 명령 전달 + 이벤트·결과·상태 수신. 반환 요약 dict. 실패 시 예외."""
        aid, secret = agent["id"], agent["secret"]
        st = self._pull_state.setdefault(aid, {"last_batch": None})
        cmds = self.pending_commands(aid)
        body = json.dumps({"ack": st["last_batch"], "commands": cmds, "server_time": int(time.time())}).encode()
        ts, nonce = int(time.time()), uuid.uuid4().hex
        headers = {"Content-Type": "application/json", "X-Agent-Id": aid, "X-Timestamp": str(ts), "X-Nonce": nonce,
                   "X-Signature": sign_request(secret, "SRV", PULL_PATH, ts, nonce, body),
                   "User-Agent": "SelS-Server"}
        status, rh, data = pinned_post(agent["pull_url"], agent["pull_fp"], PULL_PATH, headers, body,
                                       timeout=self.pull_timeout)
        if status != 200:
            raise RuntimeError(f"에이전트 응답 {status}: {data[:200]!r}")
        sig = str(rh.get("x-signature") or "").strip().lower()
        # 16진수 64자가 아닌 서명(비 ASCII 포함)은 compare_digest 가 TypeError 를 내므로 형식부터 본다
        if not SIG_RE.match(sig) or not hmac.compare_digest(
                sign_request(secret, "AGT", PULL_PATH, rh.get("x-timestamp", ""), nonce, data), sig):
            raise PermissionError("에이전트 응답 서명 불일치")
        raw = data
        if rh.get("content-encoding", "").lower() == "gzip":
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            raw = d.decompress(data, 64 * 1024 * 1024)
            if d.unconsumed_tail:
                raise ValueError("압축 해제 크기가 제한을 넘었습니다")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("응답 형식 오류")
        u = urlparse(agent["pull_url"])
        self.touch(aid, u.hostname)
        out = {"agent_id": aid, "commands_sent": len(cmds), "accepted": 0, "rejected": 0, "results": 0}
        batch = payload.get("batch_id")
        events = payload.get("events") if isinstance(payload.get("events"), list) else []
        if batch and batch != st["last_batch"]:
            if self.ingest_fn is None:
                raise RuntimeError("수집 처리기가 연결되지 않았습니다 (make_router 필요)")
            r = self.ingest_fn(agent, events)
            out["accepted"], out["rejected"] = r.get("accepted", 0), r.get("rejected", 0)
        if batch:
            st["last_batch"] = str(batch)[:64]
        for res in payload.get("results") or []:
            if isinstance(res, dict) and isinstance(res.get("id"), int):
                if self.set_command_result(aid, res["id"], res.get("ok") is True, _short(res.get("message"), 500)):
                    out["results"] += 1
        hb = payload.get("heartbeat")
        if isinstance(hb, dict) and self.heartbeat_fn is not None:
            self.heartbeat_fn(agent, hb)
        st["last_ok"], st["error"] = time.time(), None
        return out

    def pull_all(self) -> list[dict]:
        res = []
        for a in self.pull_agents():
            try:
                res.append(self.pull_once(a))
            except Exception as e:  # noqa: BLE001  에이전트 하나의 오류가 다른 에이전트 수집을 막으면 안 된다
                st = self._pull_state.setdefault(a["id"], {"last_batch": None})
                if st.get("error") != str(e):
                    log.warning("풀 모드 에이전트 %s(%s) 수집 실패: %s", a["hostname"], a["id"], e)
                st["error"] = str(e)
                res.append({"agent_id": a["id"], "error": str(e)})
        return res

    def pull_status(self) -> dict:
        return {k: {"last_ok": v.get("last_ok"), "error": v.get("error")} for k, v in self._pull_state.items()}

    def start_puller(self):
        """풀 모드 수집 스레드 시작 (이미 돌고 있거나 pull_interval<=0 이면 아무것도 안 함)."""
        if self.pull_interval <= 0 or self.ingest_fn is None or (self._puller and self._puller.is_alive()):
            return
        self._pull_stop.clear()

        def loop():
            while not self._pull_stop.wait(self.pull_interval):
                try:
                    if not self.pull_agents():
                        continue
                    self.pull_all()
                except Exception as e:  # noqa: BLE001
                    log.exception("풀 모드 수집 오류: %s", e)

        self._puller = threading.Thread(target=loop, name="agent-puller", daemon=True)
        self._puller.start()

    def stop_puller(self):
        self._pull_stop.set()

    def find_by_hostname(self, hostname: str) -> dict | None:
        """이 호스트 이름으로 등록된(비활성 아님) 에이전트. 도메인 부분과 대소문자는 무시한다. 없으면 None.

        같은 짧은 이름의 에이전트가 여럿이면(web01.a.example, web01.b.example) 전체 이름이 정확히 같은
        하나를 고르고, 그래도 하나로 정해지지 않으면 None 을 돌려준다. 아무거나 골라 엉뚱한 서버를
        격리하는 것보다 '찾지 못함'으로 두고 사람이 고르게 하는 편이 안전하다.

        예전 버전은 영문·숫자가 아닌 글자를 '_' 로 바꿔 저장했다 ('관제서버-1' 도 '영업서버-1' 도 '____-1').
        그렇게 저장된 이름과만 맞는 경우에는 어느 서버인지 확실하지 않으므로, 돌려주는 값에
        name_uncertain=True 를 붙인다 (부르는 쪽은 자동으로 격리하지 말고 사람에게 물어야 한다).
        그런 후보가 여럿이면 None.
        """
        def full(v):
            return _clean_hostname(v).strip(".").lower()

        want = host_key(hostname)
        if not hostname or not want or want == "unknown":
            return None
        old = host_key(hostname, legacy=True)
        old = old if old != want else None      # 영문·숫자뿐인 이름은 예전 방식과 결과가 같다
        found, vague = {}, {}
        for a in self.list_agents():
            if a["disabled"]:
                continue
            k = host_key(a["hostname"])
            if k == want:
                found[a["id"]] = a
            elif old is not None and k == old:
                vague[a["id"]] = a               # 예전 방식으로 뭉개진 이름과만 같다
        pick = None
        if len(found) == 1:
            pick = next(iter(found.values()))
        elif len(found) > 1:
            exact = [a for a in found.values() if full(a["hostname"]) == full(hostname)]
            if len(exact) == 1:
                pick = exact[0]
            else:
                log.warning("호스트 이름 %s 에 해당하는 에이전트가 %d개라 하나로 정할 수 없습니다 (%s)",
                            _short(hostname, 100), len(found), ", ".join(sorted(found)))
                return None
        if pick is not None:
            # 같은 이름으로 새로 등록된 것이 있어도, 예전 방식으로 저장된 후보가 함께 있으면 확실하지 않다
            pick["name_uncertain"] = bool(vague)
            return pick
        if len(vague) == 1:
            pick = next(iter(vague.values()))
            pick["name_uncertain"] = True
            log.warning("호스트 이름 %s 은(는) 예전 방식으로 저장된 이름 '%s'(%s)와만 맞습니다. 어느 서버인지 확실하지 "
                        "않으니 그 서버의 에이전트를 다시 등록하세요.", _short(hostname, 100), pick["hostname"], pick["id"])
            return pick
        if vague:
            log.warning("호스트 이름 %s 에 해당할 수 있는 에이전트가 %d개(예전 방식으로 저장된 이름)라 하나로 정할 수 "
                        "없습니다 (%s)", _short(hostname, 100), len(vague), ", ".join(sorted(vague)))
        return None

    def isolate(self, agent_id: str, reason: str = "", minutes: int | None = None) -> tuple[bool, str]:
        """격리 명령을 큐에 넣는다 (서명·만료·허용 주소는 queue_command 와 같은 경로). 반환 (ok, 메시지)."""
        try:
            res = self.queue_command(agent_id, "isolate_host", {"minutes": minutes, "reason": reason})
        except ValueError as e:
            return False, f"격리 명령을 보내지 못했습니다: {e}"
        return True, f"격리 명령 #{res['id']} 을 에이전트에 보냈습니다 ({res['minutes']}분)"

    def purge(self, keep_days: int = 30):
        """끝난 명령(완료·실패·만료)과 지난 등록 토큰을 지운다. 엔진의 정리 작업(1시간마다)에서 불린다."""
        now = time.time()
        # 에이전트가 가져가지 않아 기한이 지난 명령은 먼저 '만료'로 바꾼다 (그래야 아래에서 지워진다)
        self._x("UPDATE agent_commands SET status='expired', updated=? WHERE status IN ('pending','sent') AND expires<?",
                (now, now))
        cut = now - keep_days * 86400
        self._x("DELETE FROM agent_commands WHERE created<? AND status NOT IN ('pending','sent')", (cut,))
        self._x("DELETE FROM agent_enroll_tokens WHERE expires<?", (cut,))


# ---------------------------------------------------------------- 요청 제한
class _RateLimiter:
    """키별 1분 고정 창 카운터."""

    def __init__(self, per_minute: int):
        self.per_minute = int(per_minute)
        self.buckets: dict = {}
        self.lock = threading.Lock()

    def allow(self, key, n: int = 1) -> bool:
        if self.per_minute <= 0:
            return True
        minute = int(time.time() // 60)
        with self.lock:
            m, c = self.buckets.get(key, (minute, 0))
            if m != minute:
                m, c = minute, 0
            if c + n > self.per_minute:
                self.buckets[key] = (m, c)
                return False
            self.buckets[key] = (m, c + n)
            if len(self.buckets) > 10000:
                self.buckets = {k: v for k, v in self.buckets.items() if v[0] == minute}
            return True


class _BodyTooLarge(Exception):
    pass


async def _read_body(request: Request, limit: int) -> bytes:
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > limit:
        raise _BodyTooLarge()
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise _BodyTooLarge()
    return bytes(buf)


def _err(status: int, code: str, detail: str, **extra) -> JSONResponse:
    return JSONResponse({"ok": False, "error": code, "detail": detail, **extra}, status_code=status)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _logical_path(path: str) -> str:
    i = path.find(API_PREFIX)
    return path[i:] if i >= 0 else path


# ---------------------------------------------------------------- 라우터
def make_router(registry: AgentRegistry, engine, responder, cfg: dict) -> APIRouter:
    c = (cfg or {}).get("agents") or {}
    max_batch = int(c.get("max_batch_events", 5000))
    max_line = int(c.get("max_line_bytes", 65536))
    max_body = int(c.get("max_body_bytes", 8 * 1024 * 1024))
    max_raw = int(c.get("max_decompressed_bytes", 32 * 1024 * 1024))
    req_limit = _RateLimiter(int(c.get("rate_limit_requests_per_min", 600)))
    ev_limit = _RateLimiter(int(c.get("rate_limit_events_per_min", 120000)))
    skew = registry.clock_skew
    if registry.responder is None:
        registry.responder = responder
    enroll_fails: dict = defaultdict(list)
    parsers: dict = {}
    plock = threading.Lock()
    router = APIRouter()

    # -------------------------------------------------------- 인증
    def authenticate(request: Request, body: bytes):
        """성공 시 에이전트 dict, 실패 시 JSONResponse."""
        h = request.headers
        aid, ts, nonce, sig = (h.get("x-agent-id"), h.get("x-timestamp"), h.get("x-nonce"), h.get("x-signature"))
        if not (aid and ts and nonce and sig):
            return _err(401, "missing_auth", "인증 헤더가 없습니다")
        agent = registry.get_agent(aid)
        if not agent:
            return _err(401, "unknown_agent", "등록되지 않은 에이전트입니다")
        now = time.time()
        try:
            ts_i = int(ts)
        except ValueError:
            return _err(401, "bad_timestamp", "X-Timestamp 형식 오류", server_time=int(now))
        if abs(now - ts_i) > skew:
            return _err(401, "bad_timestamp", "시각 차이가 너무 큽니다 (에이전트 서버 시계를 확인하세요)",
                        server_time=int(now))
        if not NONCE_RE.match(nonce):
            return _err(401, "bad_nonce", "X-Nonce 형식 오류")
        expected = sign_request(agent["secret"], request.method, _logical_path(request.url.path),
                                ts_i, nonce, body)
        sig = sig.strip().lower()
        # 16진수가 아닌 서명(비 ASCII 포함)은 compare_digest 가 TypeError 를 내므로 먼저 거른다
        if not SIG_RE.match(sig) or not hmac.compare_digest(expected, sig):
            log.warning("에이전트 서명 불일치: %s from %s", aid, _client_ip(request))
            return _err(401, "bad_signature", "서명이 올바르지 않습니다")
        if agent["disabled"]:
            return _err(403, "disabled", "비활성화된 에이전트입니다")
        # 속도 제한을 nonce 기록보다 먼저 본다 (거절할 요청의 nonce 를 DB 에 쌓지 않는다)
        if not req_limit.allow(aid):
            return _err(429, "rate_limited", "요청이 너무 많습니다")
        if not registry.check_nonce(aid, nonce):
            log.warning("에이전트 재전송(nonce 재사용) 거부: %s from %s", aid, _client_ip(request))
            return _err(401, "replay", "이미 사용된 nonce 입니다")
        registry.touch(aid, _client_ip(request))
        return agent

    # -------------------------------------------------------- 등록
    def do_enroll(request: Request, body: bytes):
        ip = _client_ip(request)
        now = time.time()
        enroll_fails[ip] = [t for t in enroll_fails[ip] if now - t < 300]
        if len(enroll_fails[ip]) >= 10:
            return _err(429, "rate_limited", "등록 실패가 많아 5분간 잠겼습니다")
        try:
            d = json.loads(body or b"{}")
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            return _err(400, "bad_json", "JSON 형식 오류")
        try:
            res = registry.enroll(d.get("enroll_token"), d.get("hostname"), d.get("os") or "",
                                  d.get("version") or "", ip)
        except PermissionError as e:
            enroll_fails[ip].append(now)
            log.warning("에이전트 등록 실패 from %s: %s", ip, e)
            return _err(401, "bad_token", str(e))
        return JSONResponse({"ok": True, **res, "server_time": int(now)})

    @router.post("/api/agent/enroll")
    async def enroll(request: Request):
        try:
            body = await _read_body(request, 16384)
        except _BodyTooLarge:
            return _err(413, "too_large", "요청이 너무 큽니다")
        return await run_in_threadpool(do_enroll, request, body)

    # -------------------------------------------------------- 수집
    def get_parser(agent_id: str, kind: str, src: str):
        """(파서, 잠금). 여러 줄을 모으는 파서(auditd, web)는 상태가 있어 같은 에이전트·같은 출처의
        요청이 겹치면(재전송, 풀·푸시 동시) 줄이 섞인다. 그래서 파서마다 잠금을 두고 한 번에 한 줄씩 넣는다."""
        key = (agent_id, kind, src)
        with plock:
            p = parsers.get(key)
            if p is None:
                if len(parsers) > 5000:
                    parsers.clear()
                p = parsers[key] = (make_parser(kind), threading.RLock())
            return p

    # 여러 줄을 모으는 파서(auditd)는 마지막 사건이 다음 줄이 올 때까지 안 나온다. 에이전트가 조용해지면
    # 그 사건이 계속 묶여 있으므로, 한동안 새 줄이 없는 파서는 모아 둔 것을 내보낸다.
    # 배치가 끝날 때마다 내보내면 배치 사이에 걸친 사건이 둘로 쪼개지므로 시간으로만 판단한다.
    pseen: dict = {}          # (agent_id, kind, src) -> (마지막으로 줄을 넣은 시각, 호스트 이름)
    flusher = {"started": False}

    def flush_idle(idle: float = 10.0, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        with plock:
            due = [(k, parsers.get(k), v[1]) for k, v in pseen.items() if now - v[0] >= idle]
            for k, _p, _h in due:
                pseen.pop(k, None)
        n = 0
        for key, p, hostname in due:
            if p is None:
                continue
            parser, plk = p
            has, flush = getattr(parser, "has_pending", None), getattr(parser, "flush", None)
            if has is None or flush is None:
                continue
            with plk:
                if not has():
                    continue
                for ev in flush():
                    try:
                        ev.host = hostname
                        ev.fields["agent_id"] = key[0]
                        engine.ingest_event(ev)
                        n += 1
                    except Exception as e:  # noqa: BLE001
                        log.warning("에이전트 %s 모아 둔 사건 처리 오류: %s", key[0], e)
        return n

    def _flush_loop():
        while True:
            time.sleep(3)
            try:
                flush_idle()
            except Exception as e:  # noqa: BLE001
                log.warning("모아 둔 사건 내보내기 오류: %s", e)

    def note_line(key, parser, hostname: str):
        if getattr(parser, "has_pending", None) is None:
            return
        with plock:
            pseen[key] = (time.monotonic(), hostname)
            if not flusher["started"]:
                flusher["started"] = True
                threading.Thread(target=_flush_loop, name="agent-parser-flush", daemon=True).start()

    router.flush_idle_parsers = flush_idle   # 시험·점검용

    def tagger(parser, agent_id: str, hostname: str, reported: str):
        def tag(ev):
            if ev is not None:
                ev.host = hostname
                ev.fields["agent_id"] = agent_id
                if reported and reported != hostname:
                    ev.fields["reported_host"] = reported
            return ev

        def parse(line, host=None):
            return tag(parser(line, hostname))

        # 한 줄에 사건이 여러 개 끝나는 파서(auditd)는 나머지를 pop_ready 로 내준다. 이것을 가리면
        # 엔진이 남은 사건을 꺼내지 못해 다음 줄이 올 때마다 하나씩 늦게 나온다 (마지막 것은 영영 안 나올 수 있다).
        pop = getattr(parser, "pop_ready", None)
        if pop is not None:
            parse.pop_ready = lambda: tag(pop())
        return parse

    def process(agent: dict, events: list) -> dict:
        aid, hostname = agent["id"], agent["hostname"]
        accepted = rejected = 0
        for e in events:
            try:
                if not isinstance(e, dict):
                    raise ValueError("event")
                kind = str(e.get("kind") or "").lower()
                reported = _short(e.get("host"), 255) if e.get("host") else ""
                if kind == "winevent":
                    rec = e.get("record")
                    if not isinstance(rec, dict) or len(json.dumps(rec, ensure_ascii=False)) > max_line:
                        raise ValueError("record")
                    ev = parse_winevent(rec, hostname)
                    ev.host = hostname
                    ev.fields["agent_id"] = aid
                    if reported and reported != hostname:
                        ev.fields["reported_host"] = reported
                    engine.ingest_event(ev)
                elif kind == "container":
                    line = e.get("line")
                    if not isinstance(line, str) or len(line.encode("utf-8", "replace")) > max_line:
                        raise ValueError("line")
                    ev = containers.parse_line(line, hostname)
                    if ev is None:
                        raise ValueError("container")
                    ev.host = hostname
                    ev.fields["agent_id"] = aid
                    engine.ingest_event(ev)
                elif kind in LINE_KINDS:
                    line = e.get("line")
                    if not isinstance(line, str) or len(line.encode("utf-8", "replace")) > max_line:
                        raise ValueError("line")
                    if kind == "auto":
                        kind = classify_syslog(line)
                    src = _short(e.get("src"), 64)
                    parser, plk = get_parser(aid, kind, src)
                    with plk:   # 파서에 넣고 끝난 사건을 꺼내는 것까지 한 묶음으로 (순서: 파서 잠금 -> 엔진 잠금)
                        engine.ingest(tagger(parser, aid, hostname, reported), line, hostname)
                    note_line((aid, kind, src), parser, hostname)
                else:
                    raise ValueError("kind")
                accepted += 1
            except Exception:  # noqa: BLE001  잘못된 이벤트 하나로 배치 전체가 멈추면 안 된다
                rejected += 1
        return {"ok": True, "accepted": accepted, "rejected": rejected, "server_time": int(time.time())}

    def do_ingest(request: Request, body: bytes):
        agent = authenticate(request, body)
        if isinstance(agent, JSONResponse):
            return agent
        raw = body
        if request.headers.get("content-encoding", "").lower() == "gzip" or body[:2] == b"\x1f\x8b":
            try:
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw = d.decompress(body, max_raw)
                if d.unconsumed_tail:
                    return _err(413, "too_large", "압축 해제 크기가 제한을 넘었습니다")
            except zlib.error:
                return _err(400, "bad_gzip", "gzip 형식 오류")
        try:
            payload = json.loads(raw)
            events = payload.get("events") if isinstance(payload, dict) else None
            if not isinstance(events, list):
                raise ValueError
        except ValueError:
            return _err(400, "bad_json", "JSON 형식 오류 (events 목록 필요)")
        if len(events) > max_batch:
            return _err(413, "batch_too_large", f"배치당 최대 {max_batch}건까지 보낼 수 있습니다")
        if not ev_limit.allow(agent["id"], len(events)):
            return _err(429, "rate_limited", "이벤트 전송량이 제한을 넘었습니다")
        return JSONResponse(process(agent, events))

    @router.post("/api/agent/ingest")
    async def ingest(request: Request):
        try:
            body = await _read_body(request, max_body)
        except _BodyTooLarge:
            return _err(413, "too_large", "요청이 너무 큽니다")
        return await run_in_threadpool(do_ingest, request, body)

    # -------------------------------------------------------- 상태 보고
    def save_heartbeat(agent: dict, d: dict):
        info = {k: d.get(k) for k in ("hostname", "uptime", "python", "spool_bytes", "queue", "sources",
                                      "ips_backend", "blocks", "sent", "dropped", "mode", "isolated",
                                      "isolation_expires", "response") if k in d}
        # 격리 상태 보충 정보: 뒤에서 마저 거는 규칙 수, 실패 수, 지워져서 다시 건 횟수·시각, 문제 설명
        for k in ("isolation_pending", "isolation_soft_failed", "isolation_reapplied"):
            v = d.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                info[k] = max(0, min(v, 1_000_000))
        v = d.get("isolation_reapplied_at")
        if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v < 4_102_444_800:
            info["isolation_reapplied_at"] = float(v)
        if isinstance(d.get("isolation_problem"), str) and d["isolation_problem"]:
            info["isolation_problem"] = _short(d["isolation_problem"], 200)
            log.warning("에이전트 %s 격리 문제 보고: %s", agent.get("id"), info["isolation_problem"])
        if "hostname" in info:
            info["hostname"] = _short(info["hostname"], 255)  # 보고된 값(참고용). 이벤트 host 는 등록 이름 사용
        registry.touch(agent["id"], None, d.get("version"), d.get("os"), info)

    def do_heartbeat(request: Request, body: bytes):
        agent = authenticate(request, body)
        if isinstance(agent, JSONResponse):
            return agent
        try:
            d = json.loads(body or b"{}")
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            return _err(400, "bad_json", "JSON 형식 오류")
        save_heartbeat(agent, d)
        return JSONResponse({"ok": True, "server_time": int(time.time())})

    @router.post("/api/agent/heartbeat")
    async def heartbeat(request: Request):
        try:
            body = await _read_body(request, 65536)
        except _BodyTooLarge:
            return _err(413, "too_large", "요청이 너무 큽니다")
        return await run_in_threadpool(do_heartbeat, request, body)

    # -------------------------------------------------------- 명령
    def do_commands(request: Request, body: bytes):
        agent = authenticate(request, body)
        if isinstance(agent, JSONResponse):
            return agent
        return JSONResponse({"ok": True, "commands": registry.pending_commands(agent["id"]),
                             "server_time": int(time.time())})

    @router.get("/api/agent/commands")
    async def commands(request: Request):
        try:
            body = await _read_body(request, 1024)
        except _BodyTooLarge:
            return _err(413, "too_large", "요청이 너무 큽니다")
        return await run_in_threadpool(do_commands, request, body)

    def do_result(request: Request, body: bytes, cmd_id: int):
        agent = authenticate(request, body)
        if isinstance(agent, JSONResponse):
            return agent
        try:
            d = json.loads(body or b"{}")
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            return _err(400, "bad_json", "JSON 형식 오류")
        ok = d.get("ok") is True
        msg = _short(d.get("message"), 500)
        if not registry.set_command_result(agent["id"], cmd_id, ok, msg):
            return _err(404, "not_found", "해당 명령이 없거나 이미 처리되었습니다")
        lvl = logging.WARNING if ok else logging.ERROR
        log.log(lvl, "에이전트 %s(%s) 명령 #%s 결과: %s %s", agent["hostname"], agent["id"], cmd_id,
                "성공" if ok else "실패", msg)
        return JSONResponse({"ok": True})

    @router.post("/api/agent/commands/{cmd_id}/result")
    async def command_result(cmd_id: int, request: Request):
        try:
            body = await _read_body(request, 16384)
        except _BodyTooLarge:
            return _err(413, "too_large", "요청이 너무 큽니다")
        return await run_in_threadpool(do_result, request, body, cmd_id)

    # 풀 모드도 같은 처리 경로를 쓴다
    registry.ingest_fn = process
    registry.heartbeat_fn = save_heartbeat
    containers.ensure_detector(engine)
    if registry.pull_agents():
        registry.start_puller()
    return router


# ---------------------------------------------------------------- 관리자용 (인증은 통합하는 쪽에서 dependencies 로)
class _DisableBody(BaseModel):
    disabled: bool


class _TokenBody(BaseModel):
    ttl_hours: float = Field(24, gt=0, le=24 * 30, allow_inf_nan=False)  # 최대 30일
    note: str = Field("", max_length=200)


class _CommandBody(BaseModel):
    type: str = Field(max_length=32)
    ip: str = Field(max_length=64)
    minutes: int | None = Field(None, ge=0, le=MAX_MINUTES)
    reason: str = Field("대시보드 원격 명령", max_length=200)


class _IsolateBody(BaseModel):
    minutes: int | None = Field(DEFAULT_ISOLATE_MINUTES, ge=0, le=MAX_MINUTES)
    reason: str = Field("대시보드 격리", max_length=200)


class _ReasonBody(BaseModel):
    reason: str = Field("대시보드 격리 해제", max_length=200)


class _KillBody(BaseModel):
    pid: int | None = Field(None, ge=1, le=2 ** 31 - 1)
    image: str | None = Field(None, max_length=520)
    reason: str = Field("대시보드 프로세스 종료", max_length=200)


class _PullBody(BaseModel):
    url: str = Field("", max_length=300)
    fingerprint: str = Field("", max_length=200)


class _PullRegisterBody(BaseModel):
    hostname: str = Field(max_length=255)
    url: str = Field(max_length=300)
    fingerprint: str = Field(max_length=200)
    os: str = Field("", max_length=64)


class _RemoteBlockBody(BaseModel):
    ip: str = Field(max_length=64)
    minutes: int | None = Field(None, ge=0, le=MAX_MINUTES)
    reason: str = Field("대시보드 원격 차단", max_length=200)


def make_admin_router(registry: AgentRegistry, read_dependencies=None, write_dependencies=None,
                      audit=None) -> APIRouter:
    """관리 화면용 엔드포인트. 반드시 대시보드 인증(read)·인증+CSRF(write) 의존성을 넘겨서 사용한다.

    모든 변경 작업을 감사 로그에 남긴다. audit(request, action, target, detail, ok) 를 주지 않으면
    app.state.auth_store.audit_request 로 기록한다.
    """
    R, W = list(read_dependencies or []), list(write_dependencies or [])
    if not R or not W:
        raise ValueError("관리자 라우터에는 인증 의존성이 필요합니다")
    router = APIRouter()

    def note(request: Request, action: str, target="", detail=None, ok=True):
        record(request, action, str(target), detail, ok)

    def bad(e: Exception) -> JSONResponse:
        return JSONResponse({"ok": False, "message": str(e)}, status_code=400)

    def record(request: Request, action: str, target: str, detail: dict, ok: bool):
        try:
            if audit is not None:
                audit(request, action, target, detail, ok)
            else:
                store = getattr(request.app.state, "auth_store", None)
                if store is not None:
                    store.audit_request(request, action, target, detail, ok)
        except Exception as e:  # noqa: BLE001
            log.warning("감사 기록 실패(%s): %s", action, e)
        log.warning("관리 명령 %s %s %s -> %s", action, target, detail, "접수" if ok else "거부")

    def queue_audited(request: Request, agent_id: str, type_: str, payload: dict, action: str):
        try:
            res = registry.queue_command(agent_id, type_, payload)
        except ValueError as e:
            record(request, action, agent_id, {**payload, "error": str(e)}, False)
            return bad(e)
        record(request, action, agent_id, {**payload, "command_id": res["id"]}, True)
        return {"ok": True, **res}

    @router.post("/api/agents/pull-register", dependencies=W)
    def pull_register(body: _PullRegisterBody, request: Request):
        try:
            res = registry.register_pull_agent(body.hostname, body.url, body.fingerprint, body.os)
        except ValueError as e:
            record(request, "agent.pull_register", body.hostname, {"url": body.url, "error": str(e)}, False)
            return bad(e)
        record(request, "agent.pull_register", res["agent_id"], {"url": res["pull_url"], "fp": res["pull_fp"]}, True)
        return {"ok": True, **res}

    @router.get("/api/agents/pull-status", dependencies=R)
    def pull_status():
        return registry.pull_status()

    @router.get("/api/agents/tokens", dependencies=R)
    def tokens():
        return registry.list_enroll_tokens()

    @router.post("/api/agents/tokens", dependencies=W)
    def new_token(body: _TokenBody, request: Request):
        t = registry.create_enroll_token(int(body.ttl_hours * 3600), body.note)
        note(request, "agent.token.create", t.get("id", ""), {"ttl_hours": body.ttl_hours, "note": body.note})
        return t

    @router.delete("/api/agents/tokens/{token_id}", dependencies=W)
    def revoke_token(token_id: int, request: Request):
        ok = registry.revoke_enroll_token(token_id)
        note(request, "agent.token.revoke", token_id, None, ok)
        return {"ok": ok}

    @router.get("/api/agents/commands", dependencies=R)
    def commands(agent_id: str | None = None, limit: int = 200):
        return registry.list_commands(agent_id, limit)

    @router.post("/api/agents/remote-block", dependencies=W)
    def remote_block(body: _RemoteBlockBody, request: Request):
        try:
            res = registry.remote_block(body.ip, body.reason, body.minutes)
        except ValueError as e:
            note(request, "agent.remote_block", body.ip, {"error": str(e)}, False)
            return bad(e)
        note(request, "agent.remote_block", body.ip, {"queued": res.get("queued"), "minutes": body.minutes})
        return {"ok": True, **res}

    @router.get("/api/agents", dependencies=R)
    def agents():
        return registry.list_agents()

    @router.post("/api/agents/{agent_id}/disable", dependencies=W)
    def disable(agent_id: str, body: _DisableBody, request: Request):
        ok = registry.set_disabled(agent_id, body.disabled)
        note(request, "agent.disable" if body.disabled else "agent.enable", agent_id, None, ok)
        return {"ok": ok}

    @router.delete("/api/agents/{agent_id}", dependencies=W)
    def delete(agent_id: str, request: Request):
        ok = registry.delete_agent(agent_id)
        note(request, "agent.delete", agent_id, None, ok)
        return {"ok": ok}

    @router.post("/api/agents/{agent_id}/isolate", dependencies=W)
    def isolate(agent_id: str, body: _IsolateBody, request: Request):
        return queue_audited(request, agent_id, "isolate_host", {"minutes": body.minutes, "reason": body.reason},
                             "agent.isolate")

    @router.post("/api/agents/{agent_id}/unisolate", dependencies=W)
    def unisolate(agent_id: str, request: Request, body: _ReasonBody | None = None):
        return queue_audited(request, agent_id, "unisolate_host", {"reason": (body or _ReasonBody()).reason},
                             "agent.unisolate")

    @router.post("/api/agents/{agent_id}/kill", dependencies=W)
    def kill(agent_id: str, body: _KillBody, request: Request):
        return queue_audited(request, agent_id, "kill_process",
                             {"pid": body.pid, "image": body.image, "reason": body.reason}, "agent.kill")

    @router.post("/api/agents/{agent_id}/pull", dependencies=W)
    def set_pull(agent_id: str, body: _PullBody, request: Request):
        try:
            ok = registry.set_pull(agent_id, body.url or None, body.fingerprint or None)
        except ValueError as e:
            record(request, "agent.pull", agent_id, {"url": body.url, "error": str(e)}, False)
            return bad(e)
        record(request, "agent.pull", agent_id, {"url": body.url, "fp": body.fingerprint}, ok)
        return {"ok": ok}

    @router.post("/api/agents/{agent_id}/commands", dependencies=W)
    def queue(agent_id: str, body: _CommandBody, request: Request):
        try:
            res = registry.queue_command(agent_id, body.type,
                                         {"ip": body.ip, "minutes": body.minutes, "reason": body.reason})
        except ValueError as e:
            note(request, "agent.command", agent_id, {"type": body.type, "ip": body.ip, "error": str(e)}, False)
            return bad(e)
        note(request, "agent.command", agent_id, {"type": body.type, "ip": body.ip, "id": res.get("id")})
        return {"ok": True, **res}

    return router

def install_responder_hook(responder, registry: AgentRegistry):
    """Responder.block/unblock 뒤에 모든 에이전트로 차단/해제 명령을 퍼뜨리도록 감싼다.

    자동 차단(on_alert), 대시보드 수동 차단, 만료 해제(_expiry_loop) 모두 self.block/self.unblock 을
    거치므로 이 한 줄로 원격 서버 전체에 같은 IPS 조치가 적용된다.
    """
    orig_block, orig_unblock = responder.block, responder.unblock

    def block(ip, reason, alert_id=None, minutes=None, by="manual"):
        ok, msg = orig_block(ip, reason, alert_id, minutes, by)
        if getattr(responder, "mode", "manual") != "off":
            try:
                r = registry.remote_block(ip, reason, minutes)
                if r["queued"]:
                    msg = f"{msg} / 에이전트 {r['queued']}대에 차단 명령 전송"
            except ValueError as e:
                log.info("원격 차단 생략: %s", e)
            except Exception as e:  # noqa: BLE001
                log.exception("원격 차단 명령 전송 실패: %s", e)
        return ok, msg

    def unblock(ip, why="수동 해제"):
        ok, msg = orig_unblock(ip, why)
        try:
            r = registry.remote_unblock(ip, why)
            if r["queued"]:
                msg = f"{msg} / 에이전트 {r['queued']}대에 해제 명령 전송"
        except Exception as e:  # noqa: BLE001
            log.warning("원격 해제 명령 전송 실패: %s", e)
        return ok, msg

    responder.block, responder.unblock = block, unblock
    return responder
