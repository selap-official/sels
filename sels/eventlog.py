"""원본 로그 저장과 검색 (사고 조사용).

- 수집한 모든 이벤트를 별도 DB(data/events.db)에 남긴다. 경보 DB 와 나눠서 검색이 경보 처리를 막지 않게 한다.
- 수집 경로는 메모리 버퍼에 넣기만 하고, 백그라운드 스레드가 2초마다 한꺼번에 쓴다.
- 보관 기간(기본 30일)이 지나면 지운다. 한 줄은 최대 4000자까지 저장한다.
- 검색은 기간 + IP/계정/서버/수집원 + 단어(모두 포함) 조건. 오래 걸리면 중간까지만 돌려준다.
"""
from __future__ import annotations

import logging
import os
import sqlite3
import threading
import time

log = logging.getLogger("sels.eventlog")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, source TEXT, host TEXT, src_ip TEXT, user TEXT, message TEXT, raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_ev_ip ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_ev_user ON events(user, ts);
CREATE INDEX IF NOT EXISTS idx_ev_host ON events(host, ts);
"""
COLS = ("id", "ts", "source", "host", "src_ip", "user", "message", "raw")


def scrub_text(s):
    """저장할 수 없는 글자(짝 없는 서로게이트)를 '?' 로 바꾼다. 문자열이 아니면 그대로 돌려준다.

    JSON 의 "\\ud800" 처럼 짝 없는 서로게이트는 파이썬 문자열에는 들어가지만 UTF-8 로 바꿀 수 없어,
    sqlite 에 넣는 순간 UnicodeEncodeError 가 난다. 에이전트가 보낸 묶음이나 eve.json 한 줄에 그런 글자가
    하나 있으면 그 이벤트의 경보 저장이 실패하고, 원본 로그는 그 줄 뒤의 것까지 함께 사라졌다.
    대부분의 문자열은 그대로 통과한다 (ASCII 는 바로, 그 밖은 한 번 인코딩해 보고).
    """
    if not isinstance(s, str) or s.isascii():
        return s
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-8", "replace").decode("utf-8")


def scrub(v, depth: int = 0):
    """scrub_text 를 리스트·튜플·사전 안의 문자열까지 적용한다 (사전의 키 포함)."""
    if isinstance(v, str):
        return scrub_text(v)
    if depth > 8:
        return v
    if isinstance(v, list):
        return [scrub(x, depth + 1) for x in v]
    if isinstance(v, tuple):
        return tuple(scrub(x, depth + 1) for x in v)
    if isinstance(v, dict):
        return {scrub(k, depth + 1): scrub(x, depth + 1) for k, x in v.items()}
    return v


def _esc_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class EventLog:
    def __init__(self, path: str, keep_days: float = 30, max_raw: int = 4000, max_buffer: int = 50000,
                 flush_interval: float = 2.0):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.keep_days, self.max_raw, self.max_buffer = float(keep_days), int(max_raw), int(max_buffer)
        self.flush_interval = flush_interval
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.buf: list[tuple] = []
        self.buf_lock = threading.Lock()
        self.dropped = 0
        self.written = 0
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
            self.db.commit()

    @classmethod
    def from_config(cls, cfg: dict, base_dir: str) -> "EventLog | None":
        c = cfg.get("event_log") or {}
        if not c.get("enabled", True):
            return None
        p = c.get("path", "data/events.db")
        p = p if os.path.isabs(p) else os.path.join(base_dir, p)
        return cls(p, keep_days=c.get("keep_days", 30), max_raw=c.get("max_line", 4000))

    # ---------------------------------------------------------------- 쓰기
    def add(self, ev):
        raw = scrub_text(str(ev.raw or "")[: self.max_raw])
        msg = scrub_text(str(ev.message or "")[: self.max_raw])
        row = (float(ev.ts or time.time()), scrub_text(ev.source), scrub_text(ev.host), scrub_text(ev.src_ip),
               scrub_text(ev.user), msg if msg != raw else "", raw)
        with self.buf_lock:
            if len(self.buf) >= self.max_buffer:
                self.dropped += 1
                return
            self.buf.append(row)

    def flush(self) -> int:
        with self.buf_lock:
            rows, self.buf = self.buf, []
        if not rows:
            return 0
        sql = "INSERT INTO events(ts,source,host,src_ip,user,message,raw) VALUES(?,?,?,?,?,?,?)"
        n = len(rows)
        with self.lock:
            try:
                self.db.executemany(sql, rows)
            except (UnicodeError, sqlite3.InterfaceError, sqlite3.ProgrammingError, TypeError, ValueError) as e:
                # 넣을 수 없는 줄 하나 때문에 묶음 전체(그 줄 뒤의 것까지)를 잃지 않는다: 되돌리고 한 줄씩 넣는다
                self.db.rollback()
                n = 0
                for row in rows:
                    try:
                        self.db.execute(sql, tuple(scrub_text(x) if isinstance(x, str) else
                                                   (x if isinstance(x, (int, float, type(None))) else str(x))
                                                   for x in row))
                        n += 1
                    except Exception:  # noqa: BLE001
                        self.dropped += 1
                log.warning("원본 로그 %d건 중 %d건을 저장하지 못했습니다: %s", len(rows), len(rows) - n, e)
            self.db.commit()
        self.written += n
        return n

    def purge(self, now: float | None = None) -> int:
        cut = (time.time() if now is None else now) - self.keep_days * 86400
        with self.lock:
            n = self.db.execute("DELETE FROM events WHERE ts<?", (cut,)).rowcount
            self.db.commit()
        return n

    def start(self):
        threading.Thread(target=self._loop, name="eventlog", daemon=True).start()

    def _loop(self):
        last_purge = 0.0
        while True:
            time.sleep(self.flush_interval)
            try:
                self.flush()
                if time.time() - last_purge > 3600:
                    last_purge = time.time()
                    n = self.purge()
                    if n:
                        log.info("보관 기간이 지난 원본 로그 %d건 정리", n)
            except Exception as e:  # noqa: BLE001
                log.warning("원본 로그 저장 실패: %s", e)

    # ---------------------------------------------------------------- 검색
    def search(self, q: str = "", ip: str = "", user: str = "", host: str = "", source: str = "",
               since: float = 0, until: float | None = None, limit: int = 200, time_budget: float = 3.0) -> dict:
        """최신순. {'rows', 'count', 'truncated'(시간 초과로 중간까지만), 'limited'(limit 도달)}"""
        self.flush()
        where, args = ["ts>=?"], [float(since)]
        if until:
            where.append("ts<=?")
            args.append(float(until))
        for col, val in (("src_ip", ip), ("user", user), ("host", host), ("source", source)):
            if val:
                where.append(f"{col}=?")
                args.append(val.strip())
        for term in (q or "").split()[:8]:
            where.append("(raw LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')")
            pat = f"%{_esc_like(term)}%"
            args += [pat, pat]
        limit = max(1, min(int(limit), 100000))
        sql = f"SELECT {','.join(COLS)} FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC, id DESC LIMIT ?"
        deadline = time.monotonic() + time_budget
        rows, truncated = [], False
        with self.lock:
            self.db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 20000)
            try:
                cur = self.db.execute(sql, args + [limit])
                for r in cur:
                    rows.append(dict(r))
            except sqlite3.OperationalError as e:
                if "interrupt" not in str(e).lower():
                    raise
                truncated = True
            finally:
                self.db.set_progress_handler(None, 0)
        for r in rows:
            if not r["message"]:
                r["message"] = r["raw"]
        return {"rows": rows, "count": len(rows), "truncated": truncated, "limited": len(rows) >= limit}

    def status(self) -> dict:
        with self.lock:
            r = self.db.execute("SELECT COUNT(*) n, MIN(ts) oldest, MAX(ts) newest FROM events").fetchone()
        try:
            size = os.path.getsize(self.path) + (os.path.getsize(self.path + "-wal")
                                                 if os.path.exists(self.path + "-wal") else 0)
        except OSError:
            size = 0
        return {"events": r["n"], "oldest": r["oldest"], "newest": r["newest"], "size_bytes": size,
                "keep_days": self.keep_days, "buffered": len(self.buf), "dropped": self.dropped}
