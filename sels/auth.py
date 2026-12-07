"""계정/세션/2단계 인증(TOTP)/감사 로그.

- 비밀번호: PBKDF2-HMAC-SHA256 (600,000회, 16바이트 salt)
- 세션: 무작위 토큰을 HttpOnly 쿠키로, DB 에는 SHA-256 해시만 저장. 유휴 30분 / 최대 12시간.
- CSRF: 세션별 토큰을 /api/auth/me 로 받아 GET 이외 요청에 X-CSRF-Token 헤더로 보낸다.
- TOTP: RFC 6238 (SHA1, 6자리, 30초, ±1 스텝), 재사용 방지, 1회용 복구 코드 10개.
- 역할: viewer < analyst < admin
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

log = logging.getLogger("sels.auth")
STATIC = Path(__file__).parent / "static"
COOKIE ="sels_session"
CSRF_HEADER = "X-CSRF-Token"
BACKGROUND_HEADER = "X-Background"
ROLES = {"viewer": 1, "analyst": 2, "admin": 3}
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
PBKDF2_ITER = 600_000
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
# 인증 없이 열리는 경로 (로그인 화면과 그 자원)
PUBLIC_PATHS = {"/login", "/api/auth/login", "/static/login.js", "/static/auth.css", "/static/style.css",
                "/favicon.ico"}

COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "password1234", "passw0rd", "p@ssw0rd",
    "p@ssw0rd1", "123456", "1234567", "12345678", "123456789", "1234567890", "12345678910", "0123456789",
    "qwerty", "qwerty123", "qwerty1234", "qwertyuiop", "1q2w3e4r", "1q2w3e4r5t", "1q2w3e4r!", "1qaz2wsx",
    "1qaz2wsx3edc", "qazwsx", "qazwsxedc", "asdfghjkl", "zxcvbnm", "abc123", "abcd1234", "abcd1234!",
    "a1234567", "a12345678", "aa123456", "admin", "admin123", "admin1234", "admin12345", "administrator",
    "letmein", "letmein123", "welcome", "welcome1", "welcome123", "iloveyou", "sunshine", "princess",
    "football", "baseball", "dragon", "monkey", "master", "superman", "trustno1", "changeme",
    "changeme123", "sels", "sels123", "sels1234", "security", "security123", "test1234",
    "test12345", "guest", "root", "toor", "000000", "111111", "11111111", "112233", "121212", "123123",
    "123321", "654321", "666666", "7777777", "88888888", "987654321", "9876543210", "q1w2e3r4",
    "q1w2e3r4t5", "dkssudgktpdy", "dkssud123", "sarang", "saranghae", "korea123", "seoul123",
}


# ====================================================================== 비밀번호
def hash_password(password: str, iterations: int = PBKDF2_ITER) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(iterations, base64.b64encode(salt).decode(),
                                           base64.b64encode(dk).decode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, it, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        it = int(it)
        if not 1 <= it <= 10_000_000:
            return False
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(hash_b64)
    except (ValueError, TypeError, AttributeError):
        return False
    try:
        pw = password.encode("utf-8")
    except (UnicodeEncodeError, AttributeError):  # 짝 없는 서러게이트 등: 오류가 아니라 틀린 비밀번호로 처리
        pw = b"\x00invalid"
        expected = b""
    dk = hashlib.pbkdf2_hmac("sha256", pw, salt, it)
    return hmac.compare_digest(dk, expected)


def check_password_policy(password: str, username: str = "") -> str | None:
    """정책 위반 시 한국어 사유, 통과 시 None."""
    if not isinstance(password, str) or len(password) < 10:
        return "비밀번호는 10자 이상이어야 합니다"
    if len(password) > 256:
        return "비밀번호가 너무 깁니다 (최대 256자)"
    classes = sum([any(c.islower() and c.isascii() for c in password),
                   any(c.isupper() and c.isascii() for c in password),
                   any(c.isdigit() for c in password),
                   any(not (c.isascii() and c.isalnum()) for c in password)])
    if classes < 2:
        return "영문 대/소문자, 숫자, 특수문자 중 두 종류 이상을 섞어 주세요"
    low = password.lower()
    if low in COMMON_PASSWORDS or len(set(low)) <= 2:
        return "너무 흔하거나 추측하기 쉬운 비밀번호입니다"
    if username and low == username.lower():
        return "아이디와 같은 비밀번호는 사용할 수 없습니다"
    return None


# ====================================================================== TOTP
def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _b32decode(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = 6) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    v = struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF
    return str(v % (10 ** digits)).zfill(digits)


def totp(secret_b32: str, t: float, digits: int = 6, step: int = 30) -> str:
    return hotp(_b32decode(secret_b32), int(t // step), digits)


def totp_match(secret_b32: str, code: str, t: float, window: int = 1, step: int = 30) -> int | None:
    """일치하는 time-step 번호를 반환(재사용 방지에 사용). 불일치면 None."""
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    key = _b32decode(secret_b32)
    base = int(t // step)
    found = None
    for d in range(-window, window + 1):
        if hmac.compare_digest(hotp(key, base + d), code) and found is None:
            found = base + d
    return found


def provisioning_uri(username: str, secret_b32: str) -> str:
    return (f"otpauth://totp/SelS%20SOC:{quote(username, safe='')}?secret={secret_b32}"
            "&issuer=SelS%20SOC&algorithm=SHA1&digits=6&period=30")


def _norm_recovery(code: str) -> str:
    return re.sub(r"[\s\-]", "", (code or "").lower())


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ====================================================================== 저장소
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  totp_secret TEXT, totp_enabled INTEGER DEFAULT 0, totp_pending TEXT, totp_last_step INTEGER DEFAULT 0,
  disabled INTEGER DEFAULT 0, created REAL, last_login REAL, must_change_pw INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL, last_seen REAL, expires REAL,
  ip TEXT, ua TEXT, csrf_token TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS recovery_codes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used REAL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, username TEXT, ip TEXT, action TEXT, target TEXT,
  detail TEXT, ok INTEGER
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
"""

USER_COLS = "id, username, role, totp_enabled, disabled, created, last_login, must_change_pw"


class AuthStore:
    def __init__(self, db: sqlite3.Connection | str | None = None, lock=None, *, cfg: dict | None = None,
                 iterations: int = PBKDF2_ITER, clock=time.time):
        if db is None or isinstance(db, (str, os.PathLike)):
            path = str(db or ":memory:")
            if path != ":memory:":
                os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            db = sqlite3.connect(path, check_same_thread=False)
        self.db = db
        self.lock = lock or threading.RLock()
        self.clock = clock
        self.iterations = iterations
        a = (cfg or {}).get("auth") or {}
        srv = (cfg or {}).get("server") or {}
        self.idle = float(a.get("idle_minutes", 30)) * 60
        self.absolute = float(a.get("absolute_hours", 12)) * 3600
        self.secure_cookie = bool(a.get("secure_cookie", srv.get("secure_cookie", False)))
        self.max_fail_user = int(a.get("max_failures", 5))
        self.max_fail_ip = int(a.get("max_failures_ip", max(10, self.max_fail_user * 2)))
        # 계정 전체 잠금은 여러 IP 를 쓰는 대입을 막기 위한 것. 낮게 잡으면 누구나 관리자를 잠글 수 있으므로 높게 둔다.
        self.max_fail_global = int(a.get("max_failures_account", max(50, self.max_fail_user * 10)))
        self.audit_keep = float(a.get("audit_retention_days", 365)) * 86400
        self.bootstrap_pw_file: str | None = None  # 첫 실행 때 만든 관리자 비밀번호 파일 (변경 뒤 지움)
        self._lock_noted: dict[str, float] = {}
        self.fail_window = float(a.get("failure_window_minutes", 15)) * 60
        self.lock_time = float(a.get("lock_minutes", 15)) * 60
        self._fails: dict[str, list[float]] = {}
        self._locked: dict[str, float] = {}
        self._fail_lock = threading.Lock()
        self._dummy = hash_password(secrets.token_hex(16), iterations)
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    # ------------------------------------------------------------ sql helpers
    def _x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def _q(self, sql, args=()) -> list[dict]:
        with self.lock:
            cur = self.db.execute(sql, args)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def _one(self, sql, args=()) -> dict | None:
        r = self._q(sql, args)
        return r[0] if r else None

    # ------------------------------------------------------------ users
    def get_user(self, user_id: int) -> dict | None:
        return self._one(f"SELECT {USER_COLS} FROM users WHERE id=?", (user_id,))

    def _user_by_name(self, username: str) -> dict | None:
        return self._one("SELECT * FROM users WHERE username=?", (username,))

    def list_users(self) -> list[dict]:
        now = self.clock()
        rows = self._q(f"SELECT {USER_COLS} FROM users ORDER BY id")
        for r in rows:
            r["sessions"] = self._q(
                "SELECT COUNT(*) AS n FROM sessions WHERE user_id=? AND expires>? AND last_seen>?",
                (r["id"], now, now - self.idle))[0]["n"]
            for k in ("totp_enabled", "disabled", "must_change_pw"):
                r[k] = bool(r[k])
        return rows

    def user_count(self) -> int:
        return self._q("SELECT COUNT(*) AS n FROM users")[0]["n"]

    def active_admin_count(self) -> int:
        return self._q("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND disabled=0")[0]["n"]

    def create_user(self, username: str, password: str, role: str = "viewer", must_change_pw: bool = True,
                    check_policy: bool = True) -> int:
        if not USERNAME_RE.match(username or ""):
            raise ValueError("아이디는 영문/숫자/._- 3~32자여야 합니다")
        if role not in ROLES:
            raise ValueError("역할 값이 올바르지 않습니다")
        if check_policy:
            err = check_password_policy(password, username)
            if err:
                raise ValueError(err)
        if self._user_by_name(username):
            raise ValueError("이미 있는 아이디입니다")
        cur = self._x("INSERT INTO users(username,pw_hash,role,created,must_change_pw) VALUES(?,?,?,?,?)",
                      (username, hash_password(password, self.iterations), role, self.clock(),
                       int(must_change_pw)))
        return cur.lastrowid

    def ensure_admin(self, initial_password: str, username: str = "admin") -> bool:
        """사용자가 하나도 없으면 admin 계정을 만든다(첫 로그인 때 비밀번호 변경 강제)."""
        with self.lock:
            if self.user_count():
                return False
            if not isinstance(initial_password, str) or len(initial_password.strip()) < 8:
                raise ValueError("관리자 초기 비밀번호가 비어 있거나 너무 짧습니다 (8자 이상)")
            self.create_user(username, initial_password, "admin", must_change_pw=True, check_policy=False)
        self.audit("system", "", "user.bootstrap", username, {}, True)
        return True

    def reset_admin(self, username: str = "") -> tuple[str, str]:
        """관리자가 비밀번호나 OTP 기기를 잃었을 때의 복구 (run.py --reset-admin, 이 PC 에서만 실행 가능).

        새 임시 비밀번호를 만들고, 2단계 인증을 끄고, 로그인된 세션을 모두 끊는다. (계정 이름, 새 비밀번호)를 돌려준다.
        """
        with self.lock:
            if username:
                u = self._user_by_name(username)
                if not u or u["role"] != "admin":
                    raise ValueError(f"관리자 계정 '{username}' 이(가) 없습니다")
            else:
                rows = self._q("SELECT * FROM users WHERE role='admin' ORDER BY disabled, id LIMIT 1")
                if not rows:
                    raise ValueError("관리자 계정이 없습니다 (처음 실행하면 자동으로 만들어집니다)")
                u = rows[0]
            password = secrets.token_urlsafe(12)
            self.set_password(u["id"], password, must_change_pw=True)
            self.totp_disable(u["id"])
            self._x("UPDATE users SET disabled=0 WHERE id=?", (u["id"],))
            self.revoke_sessions(u["id"])
        self.audit("system", "", "user.reset_cli", u["username"], {"totp_disabled": True}, True)
        return u["username"], password

    def set_password(self, user_id: int, password: str, must_change_pw: bool = False):
        self._x("UPDATE users SET pw_hash=?, must_change_pw=? WHERE id=?",
                (hash_password(password, self.iterations), int(must_change_pw), user_id))

    def update_user(self, user_id: int, *, role: str | None = None, disabled: bool | None = None):
        with self.lock:
            u = self.get_user(user_id)
            if not u:
                raise KeyError(user_id)
            if role is not None and role not in ROLES:
                raise ValueError("역할 값이 올바르지 않습니다")
            losing_admin = u["role"] == "admin" and not u["disabled"] and \
                ((role is not None and role != "admin") or disabled)
            if losing_admin and self.active_admin_count() <= 1:
                raise ValueError("마지막 관리자 계정은 권한을 낮추거나 비활성화할 수 없습니다")
            if role is not None:
                self._x("UPDATE users SET role=? WHERE id=?", (role, user_id))
            if disabled is not None:
                self._x("UPDATE users SET disabled=? WHERE id=?", (int(disabled), user_id))
                if disabled:
                    self.revoke_sessions(user_id)

    def delete_user(self, user_id: int):
        with self.lock:
            u = self.get_user(user_id)
            if not u:
                raise KeyError(user_id)
            if u["role"] == "admin" and not u["disabled"] and self.active_admin_count() <= 1:
                raise ValueError("마지막 관리자 계정은 삭제할 수 없습니다")
            self._x("DELETE FROM sessions WHERE user_id=?", (user_id,))
            self._x("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
            self._x("DELETE FROM users WHERE id=?", (user_id,))

    # ------------------------------------------------------------ TOTP
    def totp_setup(self, user_id: int) -> dict:
        u = self._one("SELECT username, totp_enabled FROM users WHERE id=?", (user_id,))
        if not u:
            raise KeyError(user_id)
        if u["totp_enabled"]:
            raise ValueError("이미 2단계 인증이 켜져 있습니다")
        secret = new_totp_secret()
        self._x("UPDATE users SET totp_pending=? WHERE id=?", (secret, user_id))
        return {"secret": secret, "uri": provisioning_uri(u["username"], secret)}

    def totp_enable(self, user_id: int, code: str) -> list[str]:
        """대기 중인 비밀키로 코드를 확인하고 켠다. 복구 코드(평문)를 1회 반환."""
        with self.lock:
            u = self._one("SELECT totp_pending, totp_enabled FROM users WHERE id=?", (user_id,))
            if not u or not u["totp_pending"]:
                raise ValueError("먼저 2단계 인증 설정을 시작하세요")
            if u["totp_enabled"]:
                raise ValueError("이미 2단계 인증이 켜져 있습니다")
            step = totp_match(u["totp_pending"], code, self.clock())
            if step is None:
                raise ValueError("인증 코드가 올바르지 않습니다")
            self._x("UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_enabled=1, "
                    "totp_last_step=? WHERE id=?", (step, user_id))
            return self.new_recovery_codes(user_id)

    def totp_disable(self, user_id: int):
        with self.lock:
            self._x("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=0, totp_last_step=0 "
                    "WHERE id=?", (user_id,))
            self._x("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))

    def new_recovery_codes(self, user_id: int, n: int = 10) -> list[str]:
        alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
        codes = []
        with self.lock:
            self._x("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
            for _ in range(n):
                raw = "".join(secrets.choice(alphabet) for _ in range(10))
                code = f"{raw[:5]}-{raw[5:]}"
                codes.append(code)
                self._x("INSERT INTO recovery_codes(user_id, code_hash) VALUES(?,?)",
                        (user_id, _sha256(_norm_recovery(code))))
        return codes

    def recovery_remaining(self, user_id: int) -> int:
        return self._q("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id=? AND used IS NULL",
                       (user_id,))[0]["n"]

    def verify_second_factor(self, user_id: int, code: str) -> str | None:
        """TOTP 또는 복구 코드 확인. 성공 시 'totp' / 'recovery', 실패 시 None. 재사용은 거부."""
        code = (code or "").strip()
        with self.lock:
            u = self._one("SELECT totp_secret, totp_enabled, totp_last_step FROM users WHERE id=?", (user_id,))
            if not u or not u["totp_enabled"] or not u["totp_secret"]:
                return None
            if re.fullmatch(r"\d{6}", code.replace(" ", "")):
                step = totp_match(u["totp_secret"], code, self.clock())
                if step is None or step <= (u["totp_last_step"] or 0):
                    return None
                self._x("UPDATE users SET totp_last_step=? WHERE id=?", (step, user_id))
                return "totp"
            h = _sha256(_norm_recovery(code))
            row = self._one("SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used IS NULL",
                            (user_id, h))
            if not row:
                return None
            self._x("UPDATE recovery_codes SET used=? WHERE id=?", (self.clock(), row["id"]))
            return "recovery"

    # ------------------------------------------------------------ brute force
    def _keys(self, ip: str, username: str, reauth: bool = False) -> list[tuple[str, int]]:
        """잠금 단위.
        - ui: 같은 IP 가 같은 계정에 실패 (기본 5회)  - ip: 한 IP 의 전체 실패 (기본 10회)
        - u : 계정 전체 실패 (기본 50회). 이 잠금은 그 계정으로 로그인한 적 있는 IP 에는 적용하지 않는다.
          (계정 이름만 알면 누구나 관리자를 계속 잠가 둘 수 있었던 문제를 막는다)
        - re: 로그인한 상태의 비밀번호 재확인. 로그인 잠금과 따로 센다.
        """
        u, i = (username or "").lower()[:64], (ip or "?")
        if reauth:
            return [(f"re:{u}|{i}", self.max_fail_user)]
        return [(f"ui:{u}|{i}", self.max_fail_user), ("ip:" + i, self.max_fail_ip), ("u:" + u, self.max_fail_global)]

    def _known_ip(self, username: str, ip: str) -> bool:
        """최근 30일 안에 이 IP 에서 이 계정으로 로그인에 성공한 적이 있는지."""
        if not username or not ip:
            return False
        return bool(self._q("SELECT 1 FROM audit_log WHERE action='login' AND ok=1 AND username=? COLLATE NOCASE "
                            "AND ip=? AND ts>? LIMIT 1", (username, ip, self.clock() - 30 * 86400)))

    def is_locked(self, ip: str, username: str, reauth: bool = False) -> bool:
        now = self.clock()
        with self._fail_lock:
            hit = [k for k, _ in self._keys(ip, username, reauth) if self._locked.get(k, 0) > now]
        if not hit:
            return False
        if all(k.startswith("u:") for k in hit) and self._known_ip(username, ip):
            return False
        return True

    def lock_first_seen(self, ip: str, username: str) -> bool:
        """잠긴 상태의 시도를 감사 로그에 1분에 한 번만 남기기 위한 확인 (요청마다 한 줄씩 쌓이지 않게)."""
        now, k = self.clock(), f"{(username or '').lower()[:64]}|{ip}"
        with self._fail_lock:
            if now - self._lock_noted.get(k, 0) < 60:
                return False
            if len(self._lock_noted) > 5000:
                self._lock_noted.clear()
            self._lock_noted[k] = now
            return True

    def record_failure(self, ip: str, username: str, reauth: bool = False):
        now = self.clock()
        with self._fail_lock:
            if len(self._fails) > 20000:  # 메모리 보호
                self._fails = {k: v for k, v in self._fails.items() if v and now - v[-1] < self.fail_window}
                self._locked = {k: v for k, v in self._locked.items() if v > now}
            for k, limit in self._keys(ip, username, reauth):
                lst = [t for t in self._fails.get(k, []) if now - t < self.fail_window] + [now]
                if len(lst) >= limit:
                    self._locked[k] = now + self.lock_time
                    lst = []
                self._fails[k] = lst

    def clear_failures(self, username: str, ip: str = ""):
        with self._fail_lock:
            u = (username or "").lower()[:64]
            for k in (f"ui:{u}|{ip or '?'}", f"re:{u}|{ip or '?'}"):
                self._fails.pop(k, None)

    def purge_audit(self, now: float | None = None) -> int:
        """보관 기간(auth.audit_retention_days, 기본 365일)이 지난 감사 로그를 지운다."""
        if self.audit_keep <= 0:
            return 0
        return self._x("DELETE FROM audit_log WHERE ts<?", ((now or self.clock()) - self.audit_keep,)).rowcount

    def authenticate(self, username: str, password: str, ip: str = "") -> dict | None:
        """비밀번호 확인 (사용자가 없어도 더미 해시로 같은 시간을 소모)."""
        u = self._user_by_name(username or "") if username else None
        ok = verify_password(password or "", u["pw_hash"] if u else self._dummy)
        if not u or not ok or u["disabled"]:
            return None
        return u

    # ------------------------------------------------------------ sessions
    def create_session(self, user_id: int, ip: str = "", ua: str = "") -> tuple[str, str]:
        now = self.clock()
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        with self.lock:
            self._x("DELETE FROM sessions WHERE expires<? OR last_seen<?", (now, now - self.idle))
            self._x("INSERT INTO sessions(token_hash,user_id,created,last_seen,expires,ip,ua,csrf_token) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (_sha256(token), user_id, now, now, now + self.absolute, ip, (ua or "")[:200], csrf))
            self._x("UPDATE users SET last_login=? WHERE id=?", (now, user_id))
        return token, csrf

    def get_session(self, token: str | None, touch: bool = True) -> dict | None:
        if not token or len(token) > 200:
            return None
        now = self.clock()
        th = _sha256(token)
        s = self._one(
            "SELECT s.token_hash, s.user_id, s.created, s.last_seen, s.expires, s.csrf_token, "
            "u.username, u.role, u.totp_enabled, u.disabled, u.must_change_pw "
            "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", (th,))
        if not s:
            return None
        if s["disabled"] or now >= s["expires"] or now - s["last_seen"] > self.idle:
            self._x("DELETE FROM sessions WHERE token_hash=?", (th,))
            return None
        if touch and now - s["last_seen"] > 15:
            self._x("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, th))
        s["totp_enabled"] = bool(s["totp_enabled"])
        s["must_change_pw"] = bool(s["must_change_pw"])
        return s

    def session_from_request(self, request: Request, touch: bool = True) -> dict | None:
        # 화면이 스스로 하는 주기적 새로 고침(X-Background: 1)은 '사용 중'으로 치지 않는다.
        # 그러지 않으면 탭을 열어 둔 채 자리를 비워도 유휴 시간 제한이 영영 걸리지 않는다.
        if request.headers.get(BACKGROUND_HEADER) == "1":
            touch = False
        return self.get_session(request.cookies.get(COOKIE), touch)

    def delete_session(self, token_hash: str):
        self._x("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def rotate_session(self, s: dict, ip: str = "", ua: str = "") -> tuple[str, str]:
        """지금 세션을 새 토큰·새 CSRF 값으로 바꾸고, 이 사용자의 다른 세션(옛 토큰 포함)을 모두 끊는다.

        비밀번호 변경·2단계 인증 켜기/끄기처럼 계정 보안이 바뀌는 순간에 쓴다. 그 전에 세션 쿠키가 새어 나갔더라도
        옛 토큰은 더 쓸 수 없다. 처음 로그인한 때부터 재는 최대 유지 시간(expires)은 늘리지 않는다.
        반환 (새 세션 토큰, 새 CSRF 값).
        """
        now = self.clock()
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        new_hash = _sha256(token)
        with self.lock:
            self._x("INSERT INTO sessions(token_hash,user_id,created,last_seen,expires,ip,ua,csrf_token) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (new_hash, s["user_id"], s.get("created") or now, now, s.get("expires") or now + self.absolute,
                     ip, (ua or "")[:200], csrf))
            self._x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (s["user_id"], new_hash))
        return token, csrf

    def revoke_sessions(self, user_id: int, except_hash: str | None = None) -> int:
        cur = self._x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, except_hash or ""))
        return cur.rowcount

    # ------------------------------------------------------------ audit
    def audit(self, username: str, ip: str, action: str, target: str = "", detail=None, ok: bool = True):
        self._x("INSERT INTO audit_log(ts,username,ip,action,target,detail,ok) VALUES(?,?,?,?,?,?,?)",
                (self.clock(), (username or "")[:64], (ip or "")[:64], action[:64], str(target or "")[:256],
                 json.dumps(detail or {}, ensure_ascii=False, default=str)[:4000], int(bool(ok))))

    def audit_request(self, request: Request, action: str, target: str = "", detail=None, ok: bool = True):
        """라우트 안에서 호출: require() 가 넣어 둔 사용자와 접속 IP 로 감사 로그를 남긴다."""
        user = getattr(request.state, "user", None) or {}
        self.audit(user.get("username", "?"), client_ip(request), action, target, detail, ok)

    def list_audit(self, limit: int = 100, offset: int = 0, username: str | None = None,
                   action: str | None = None, ok: bool | None = None, since: float | None = None,
                   until: float | None = None) -> dict:
        where, args = [], []
        if username:
            where.append("username=?")
            args.append(username)
        if action:
            where.append("action LIKE ?")
            args.append(action.replace("%", "").replace("_", r"\_") + "%")
            where[-1] += r" ESCAPE '\'"
        if ok is not None:
            where.append("ok=?")
            args.append(int(ok))
        if since is not None:
            where.append("ts>=?")
            args.append(since)
        if until is not None:
            where.append("ts<?")
            args.append(until)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self._q("SELECT COUNT(*) AS n FROM audit_log" + w, args)[0]["n"]
        rows = self._q("SELECT * FROM audit_log" + w + " ORDER BY id DESC LIMIT ? OFFSET ?",
                       args + [max(1, min(int(limit), 500)), max(0, int(offset))])
        for r in rows:
            try:
                r["detail"] = json.loads(r["detail"] or "{}")
            except ValueError:
                pass
            r["ok"] = bool(r["ok"])
        return {"items": rows, "total": total}

    # ------------------------------------------------------------ dependencies
    def authorize(self, request: Request, role: str = "viewer", allow_pw_change: bool = False) -> dict:
        s = self.session_from_request(request)
        if not s:
            raise HTTPException(401, "로그인이 필요합니다")
        if request.method not in SAFE_METHODS:
            sent = request.headers.get(CSRF_HEADER) or ""
            if not hmac.compare_digest(sent.encode(), (s["csrf_token"] or "").encode()) or not sent:
                raise HTTPException(403, "CSRF 토큰이 올바르지 않습니다")
            if not same_origin(request):
                raise HTTPException(403, "잘못된 요청 출처입니다")
        if s["must_change_pw"] and not allow_pw_change:
            raise HTTPException(403, "비밀번호를 먼저 변경해야 합니다")
        if ROLES.get(s["role"], 0) < ROLES[role]:
            raise HTTPException(403, "권한이 없습니다")
        request.state.user = s
        return s

    def require(self, role: str = "viewer", allow_pw_change: bool = False):
        if role not in ROLES:
            raise ValueError(role)

        def dep(request: Request) -> dict:
            return self.authorize(request, role, allow_pw_change)
        return dep

    def cookie_secure(self, request: Request) -> bool:
        return self.secure_cookie or request.url.scheme == "https"


# ====================================================================== 모듈 수준 도우미
_default_store: AuthStore | None = None


def require(role: str = "viewer"):
    """app.state.auth_store (없으면 마지막 make_router() 의 AuthStore) 기준의 FastAPI 의존성. 예: dependencies=[Depends(require('analyst'))]"""
    if role not in ROLES:
        raise ValueError(role)

    def dep(request: Request) -> dict:
        store = getattr(request.app.state, "auth_store", None) or _default_store
        if store is None:
            raise HTTPException(500, "인증 모듈이 초기화되지 않았습니다")
        return store.authorize(request, role)
    return dep


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


# server.public_url 의 (스킴, 호스트, 포트). 리버스 프록시가 Host 를 바꾸는 환경용
_ALLOWED_ORIGINS: set[tuple] = set()
# auth.secure_cookie: true = 'HTTPS 프록시 뒤에서 http 로 받는다' 고 관리자가 밝힌 경우. 이때는 https 출처도 받는다.
_HTTPS_FRONT = False
_origin_warned = 0.0


def _origin_parts(url: str) -> tuple | None:
    """'https://host:port' → (스킴, 호스트, 포트). 포트가 없으면 스킴의 기본 포트. 해석할 수 없으면 None."""
    try:
        u = urlsplit((url or "").strip())
        scheme, host = (u.scheme or "").lower(), (u.hostname or "").lower()
        if scheme not in ("http", "https") or not host:
            return None
        return scheme, host, u.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None


def same_origin(request: Request) -> bool:
    """Origin 헤더가 있으면 이 서버의 스킴·호스트·포트(또는 설정한 public_url)와 모두 같아야 한다
    (없으면 허용 - 구형 클라이언트/테스트).

    스킴은 실제로 받은 요청의 것(request.url.scheme)을 쓴다. HTTPS 를 직접 열면 https 이고,
    server.trusted_proxies 에 적은 프록시가 X-Forwarded-Proto 를 보내면 그 값이다.
    호스트만 비교하면 같은 이름의 http 페이지(중간자가 끼워 넣을 수 있다)가 https 대시보드로 요청을 보낼 수 있다.
    """
    global _origin_warned
    origin = request.headers.get("origin")
    if not origin:
        return True
    o = _origin_parts(origin)
    if o is None:  # 'null' 포함
        return False
    if o in _ALLOWED_ORIGINS:
        return True
    host = request.headers.get("host", "")
    schemes = [request.url.scheme] + (["https"] if _HTTPS_FRONT else [])
    if any(_origin_parts(f"{s}://{host}") == o for s in schemes):
        return True
    mine = _origin_parts(f"{request.url.scheme}://{host}")
    if mine and mine[1] == o[1] and time.time() - _origin_warned > 600:
        _origin_warned = time.time()
        log.warning("요청 출처(%s)가 이 서버 주소(%s://%s)와 스킴 또는 포트가 달라 거부했습니다. HTTPS 프록시 뒤에 두었다면 "
                    "config.yaml 의 server.public_url 에 접속 주소를 적거나 server.trusted_proxies 에 프록시 주소를 "
                    "적으세요.", origin[:200], request.url.scheme, host[:200])
    return False


def page_guard(store: AuthStore):
    """app.middleware("http")(page_guard(store)) 로 등록.
    로그인 안 된 페이지 요청은 /login 으로 303, API 는 401 JSON."""
    async def middleware(request: Request, call_next):
        path = request.url.path
        if path in PUBLIC_PATHS:
            return await call_next(request)
        s = store.session_from_request(request, touch=False)
        if s is None:
            if path.startswith("/api/"):
                return JSONResponse({"detail": "로그인이 필요합니다"}, status_code=401)
            if request.method in SAFE_METHODS and not path.startswith("/static/"):
                return RedirectResponse("/login", status_code=303)
            return JSONResponse({"detail": "로그인이 필요합니다"}, status_code=401)
        if s["must_change_pw"] and path == "/":
            return RedirectResponse("/login", status_code=303)
        return await call_next(request)
    return middleware


# ====================================================================== 라우터
class LoginBody(BaseModel):
    username: str
    password: str
    totp: str | None = None


class PasswordBody(BaseModel):
    current: str
    new: str


class CodeBody(BaseModel):
    code: str


class CurrentPasswordBody(BaseModel):
    password: str


class DisableTotpBody(BaseModel):
    password: str
    code: str


class NewUserBody(BaseModel):
    username: str
    password: str
    role: str = "viewer"


class PatchUserBody(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    password: str | None = None
    totp_reset: bool | None = None


GENERIC_FAIL = "아이디 또는 비밀번호가 올바르지 않습니다"
LOCKED_MSG = "로그인 실패가 많아 잠시 잠겼습니다. 15분 후 다시 시도하세요"


def make_router(store: AuthStore, cfg: dict | None = None) -> APIRouter:
    global _default_store, _HTTPS_FRONT
    _default_store = store
    _HTTPS_FRONT = bool(store.secure_cookie)
    _ALLOWED_ORIGINS.clear()
    pub = ((cfg or {}).get("server") or {}).get("public_url")
    if isinstance(pub, str) and pub.strip():
        pub = pub.strip()
        # 스킴 없이 호스트만 적은 예전 설정은 https 로 본다
        o = _origin_parts(pub if "://" in pub else "https://" + pub)
        if o:
            _ALLOWED_ORIGINS.add(o)
    r = APIRouter()
    me_dep = store.require("viewer", allow_pw_change=True)
    admin = store.require("admin")

    def _file(name, mt):
        return FileResponse(STATIC / name, media_type=mt)

    def _rotated(request: Request, s: dict, body: dict) -> tuple[JSONResponse, int]:
        """계정 보안이 바뀐 뒤: 지금 세션도 새 토큰으로 바꾸고(옛 토큰은 폐기) 새 CSRF 값을 응답에 담는다.

        반환 (응답, 끊은 다른 세션 수). 화면은 응답의 csrf 값을 받아 이어서 쓴다.
        """
        others = len(store._q("SELECT 1 FROM sessions WHERE user_id=? AND token_hash<>?",
                              (s["user_id"], s["token_hash"])))
        token, csrf = store.rotate_session(s, client_ip(request), request.headers.get("user-agent", ""))
        resp = JSONResponse({**body, "csrf": csrf})
        left = max(1, int((s.get("expires") or 0) - store.clock())) if s.get("expires") else int(store.absolute)
        resp.set_cookie(COOKIE, token, max_age=left, path="/", httponly=True,
                        samesite="strict", secure=store.cookie_secure(request))
        return resp, others

    # ------------------------------------------------ pages & assets
    @r.get("/login", include_in_schema=False)
    def login_page():
        return _file("login.html", "text/html")

    @r.get("/account", include_in_schema=False)
    def account_page(request: Request):
        if not store.session_from_request(request):
            return RedirectResponse("/login", status_code=303)
        return _file("account.html", "text/html")

    @r.get("/static/login.js", include_in_schema=False)
    def login_js():
        return _file("login.js", "application/javascript")

    @r.get("/static/auth.css", include_in_schema=False)
    def auth_css():
        return _file("auth.css", "text/css")

    @r.get("/static/style.css", include_in_schema=False)
    def style_css():
        return _file("style.css", "text/css")

    @r.get("/static/account.js", include_in_schema=False, dependencies=[Depends(me_dep)])
    def account_js():
        return _file("account.js", "application/javascript")

    # ------------------------------------------------ auth
    @r.post("/api/auth/login")
    def login(body: LoginBody, request: Request, response: Response):
        ip = client_ip(request)
        name = body.username.strip()[:64]
        if not same_origin(request):
            raise HTTPException(403, "잘못된 요청 출처입니다")
        if store.is_locked(ip, name):
            if store.lock_first_seen(ip, name):
                store.audit(name, ip, "login", name, {"reason": "locked"}, False)
            return JSONResponse({"detail": LOCKED_MSG}, status_code=429)
        u = store.authenticate(name, body.password, ip)
        if not u:
            store.record_failure(ip, name)
            store.audit(name, ip, "login", name, {"reason": "bad_credentials"}, False)
            return JSONResponse({"detail": GENERIC_FAIL}, status_code=401)
        factor = None
        if u["totp_enabled"]:
            if not (body.totp or "").strip():
                # 비밀번호는 맞았다는 뜻이므로 기록해 둔다 (비밀번호가 유출된 계정을 관리자가 알아볼 수 있게)
                if store.lock_first_seen(ip, "otp:" + name):
                    store.audit(u["username"], ip, "login.password_ok", u["username"], {"next": "totp"}, True)
                return JSONResponse({"detail": "OTP 인증 코드를 입력하세요", "need_totp": True}, status_code=401)
            factor = store.verify_second_factor(u["id"], body.totp)
            if not factor:
                store.record_failure(ip, name)
                store.audit(u["username"], ip, "login", u["username"], {"reason": "bad_totp"}, False)
                return JSONResponse({"detail": "인증 코드가 올바르지 않습니다", "need_totp": True}, status_code=401)
        store.clear_failures(name, ip)
        token, csrf = store.create_session(u["id"], ip, request.headers.get("user-agent", ""))
        store.audit(u["username"], ip, "login", u["username"], {"factor": factor or "password"}, True)
        resp = JSONResponse({"ok": True, "username": u["username"], "role": u["role"],
                             "must_change_pw": bool(u["must_change_pw"]), "csrf": csrf})
        resp.set_cookie(COOKIE, token, max_age=int(store.absolute), path="/", httponly=True,
                        samesite="strict", secure=store.cookie_secure(request))
        return resp

    @r.post("/api/auth/logout")
    def logout(request: Request, s: dict = Depends(me_dep)):
        store.delete_session(s["token_hash"])
        store.audit(s["username"], client_ip(request), "logout", s["username"], {}, True)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict",
                           secure=store.cookie_secure(request))
        return resp

    @r.get("/api/auth/me")
    def me(s: dict = Depends(me_dep)):
        return {"username": s["username"], "role": s["role"], "totp_enabled": s["totp_enabled"],
                "must_change_pw": s["must_change_pw"], "csrf": s["csrf_token"],
                "recovery_codes_left": store.recovery_remaining(s["user_id"]) if s["totp_enabled"] else 0,
                "idle_timeout": int(store.idle), "expires": s["expires"]}

    @r.post("/api/auth/password")
    def change_password(body: PasswordBody, request: Request, s: dict = Depends(me_dep)):
        ip = client_ip(request)
        u = store._user_by_name(s["username"])
        if store.is_locked(ip, s["username"], reauth=True):
            return JSONResponse({"detail": LOCKED_MSG}, status_code=429)
        if not u or not verify_password(body.current, u["pw_hash"]):
            store.record_failure(ip, s["username"], reauth=True)
            store.audit(s["username"], ip, "password.change", s["username"], {"reason": "bad_current"}, False)
            raise HTTPException(400, "현재 비밀번호가 올바르지 않습니다")
        err = check_password_policy(body.new, s["username"])
        try:
            same = secrets.compare_digest(body.new.encode(), body.current.encode())
        except UnicodeEncodeError:
            same, err = False, err or "비밀번호에 쓸 수 없는 문자가 있습니다"
        if not err and same:
            err = "현재 비밀번호와 다른 비밀번호를 사용하세요"
        if err:
            raise HTTPException(400, err)
        store.set_password(s["user_id"], body.new, must_change_pw=False)
        store.clear_failures(s["username"], ip)
        # 첫 실행 때 만든 초기 비밀번호 파일은 더 이상 맞지 않으므로 지운다
        if s["must_change_pw"] and store.bootstrap_pw_file:
            try:
                os.remove(store.bootstrap_pw_file)
            except OSError:
                pass
        # 다른 곳의 로그인을 끊고, 지금 세션도 새 토큰으로 바꾼다 (바꾸기 전에 새어 나간 쿠키를 못 쓰게)
        resp, n = _rotated(request, s, {"ok": True})
        store.audit(s["username"], ip, "password.change", s["username"],
                    {"other_sessions_revoked": n}, True)
        return resp

    @r.post("/api/auth/totp/setup")
    def totp_setup(body: CurrentPasswordBody, request: Request, s: dict = Depends(me_dep)):
        # 세션만으로는 시작할 수 없다. 훔친 세션으로 공격자가 자기 OTP 기기를 등록해 계정을 차지하는 것을 막는다.
        # 틀린 횟수는 비밀번호 변경·2단계 끄기와 같은 방식으로 세고 잠근다.
        ip = client_ip(request)
        if store.is_locked(ip, s["username"], reauth=True):
            return JSONResponse({"detail": LOCKED_MSG}, status_code=429)
        u = store._user_by_name(s["username"])
        if not u or not verify_password(body.password, u["pw_hash"]):
            store.record_failure(ip, s["username"], reauth=True)
            store.audit(s["username"], ip, "totp.setup", s["username"], {"reason": "bad_current"}, False)
            raise HTTPException(400, "현재 비밀번호가 올바르지 않습니다")
        try:
            res = store.totp_setup(s["user_id"])
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        store.clear_failures(s["username"], ip)
        store.audit(s["username"], ip, "totp.setup", s["username"], {}, True)
        return res

    @r.post("/api/auth/totp/enable")
    def totp_enable(body: CodeBody, request: Request, s: dict = Depends(me_dep)):
        # 틀린 코드 횟수도 비밀번호 재확인과 같은 방식으로 세고 잠근다 (코드를 끝없이 넣어 보지 못하게).
        ip = client_ip(request)
        if store.is_locked(ip, s["username"], reauth=True):
            return JSONResponse({"detail": LOCKED_MSG}, status_code=429)
        try:
            codes = store.totp_enable(s["user_id"], body.code)
        except ValueError as e:
            store.record_failure(ip, s["username"], reauth=True)
            store.audit(s["username"], ip, "totp.enable", s["username"], {"error": str(e)}, False)
            raise HTTPException(400, str(e)) from e
        store.clear_failures(s["username"], ip)
        # 2단계 인증을 켜기 전에 훔친 세션이 그대로 남지 않게 다른 로그인은 모두 끊고, 지금 세션도 새 토큰으로 바꾼다.
        resp, n = _rotated(request, s, {"ok": True, "recovery_codes": codes})
        store.audit(s["username"], ip, "totp.enable", s["username"],
                    {"other_sessions_revoked": n}, True)
        return resp

    @r.post("/api/auth/totp/disable")
    def totp_disable(body: DisableTotpBody, request: Request, s: dict = Depends(me_dep)):
        ip = client_ip(request)
        if store.is_locked(ip, s["username"], reauth=True):
            return JSONResponse({"detail": LOCKED_MSG}, status_code=429)
        u = store._user_by_name(s["username"])
        if not s["totp_enabled"]:
            raise HTTPException(400, "2단계 인증이 꺼져 있습니다")
        ok = bool(u) and verify_password(body.password, u["pw_hash"])
        ok = ok and bool(store.verify_second_factor(s["user_id"], body.code))
        if not ok:
            store.record_failure(ip, s["username"], reauth=True)
            store.audit(s["username"], ip, "totp.disable", s["username"], {}, False)
            raise HTTPException(400, "비밀번호 또는 인증 코드가 올바르지 않습니다")
        store.totp_disable(s["user_id"])
        store.clear_failures(s["username"], ip)
        resp, n = _rotated(request, s, {"ok": True})  # 다른 곳의 로그인은 끊고, 지금 세션도 새 토큰으로 바꾼다
        store.audit(s["username"], ip, "totp.disable", s["username"],
                    {"other_sessions_revoked": n}, True)
        return resp

    # ------------------------------------------------ users (admin)
    @r.get("/api/users")
    def users(s: dict = Depends(admin)):
        return store.list_users()

    @r.post("/api/users")
    def create_user(body: NewUserBody, request: Request, s: dict = Depends(admin)):
        try:
            uid = store.create_user(body.username.strip(), body.password, body.role, must_change_pw=True)
        except ValueError as e:
            store.audit(s["username"], client_ip(request), "user.create", body.username[:64],
                        {"error": str(e)}, False)
            raise HTTPException(400, str(e)) from e
        store.audit(s["username"], client_ip(request), "user.create", body.username, {"role": body.role}, True)
        return {"ok": True, "id": uid}

    def _target(uid: int) -> dict:
        u = store.get_user(uid)
        if not u:
            raise HTTPException(404, "사용자를 찾을 수 없습니다")
        return u

    @r.patch("/api/users/{uid}")
    def patch_user(uid: int, body: PatchUserBody, request: Request, s: dict = Depends(admin)):
        u = _target(uid)
        ip = client_ip(request)
        if uid == s["user_id"] and (body.disabled or (body.role and body.role != "admin")):
            raise HTTPException(400, "자기 자신의 권한을 낮추거나 비활성화할 수 없습니다")
        changes = {}
        try:
            # 먼저 모두 검증한다. 일부만 적용되고 400 이 나가면 감사 로그와 실제 상태가 어긋난다.
            if body.role is not None and body.role not in ROLES:
                raise ValueError("역할 값이 올바르지 않습니다")
            if body.password:
                err = check_password_policy(body.password, u["username"])
                if err:
                    raise ValueError(err)
            if body.role is not None or body.disabled is not None:
                store.update_user(uid, role=body.role, disabled=body.disabled)
                changes.update({k: v for k, v in (("role", body.role), ("disabled", body.disabled)) if v is not None})
            if body.password:
                store.set_password(uid, body.password, must_change_pw=True)
                store.revoke_sessions(uid)
                changes["password_reset"] = True
            if body.totp_reset:
                store.totp_disable(uid)
                # 2단계 인증이 풀린 계정에 남아 있던 로그인은 모두 끊는다 (비밀번호 초기화·권한 변경과 같게).
                # 자기 자신을 풀 때는 지금 세션만 남긴다.
                changes["sessions_revoked"] = store.revoke_sessions(
                    uid, except_hash=s["token_hash"] if uid == s["user_id"] else None)
                changes["totp_reset"] = True
        except ValueError as e:
            store.audit(s["username"], ip, "user.update", u["username"], {"error": str(e), "applied": changes}, False)
            raise HTTPException(400, str(e)) from e
        if body.role is not None and body.role != u["role"]:
            store.revoke_sessions(uid)  # 권한 변경은 재로그인으로 반영
        store.audit(s["username"], ip, "user.update", u["username"], changes, True)
        return {"ok": True}

    @r.delete("/api/users/{uid}")
    def delete_user(uid: int, request: Request, s: dict = Depends(admin)):
        u = _target(uid)
        if uid == s["user_id"]:
            raise HTTPException(400, "자기 자신은 삭제할 수 없습니다")
        try:
            store.delete_user(uid)
        except ValueError as e:
            store.audit(s["username"], client_ip(request), "user.delete", u["username"], {"error": str(e)}, False)
            raise HTTPException(400, str(e)) from e
        store.audit(s["username"], client_ip(request), "user.delete", u["username"], {}, True)
        return {"ok": True}

    @r.post("/api/users/{uid}/reset-sessions")
    def reset_sessions(uid: int, request: Request, s: dict = Depends(admin)):
        u = _target(uid)
        keep = s["token_hash"] if uid == s["user_id"] else None
        n = store.revoke_sessions(uid, except_hash=keep)
        store.audit(s["username"], client_ip(request), "user.reset_sessions", u["username"], {"revoked": n}, True)
        return {"ok": True, "revoked": n}

    @r.get("/api/audit")
    def audit(limit: int = 50, offset: int = 0, username: str | None = None, action: str | None = None,
              ok: bool | None = None, since: float | None = None, until: float | None = None,
              s: dict = Depends(admin)):
        return store.list_audit(limit, offset, username or None, action or None, ok, since, until)

    return r
