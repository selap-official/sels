"""SQLite 저장소."""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time

from .models import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, last_ts REAL, rule_id TEXT, title TEXT, severity INTEGER, category TEXT, mitre TEXT,
  src_ip TEXT, user TEXT, host TEXT, source TEXT, description TEXT,
  count INTEGER DEFAULT 1, samples TEXT, status TEXT DEFAULT 'open', block INTEGER DEFAULT 0,
  llm_status TEXT DEFAULT 'none', llm_result TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_last ON alerts(last_ts);
CREATE TABLE IF NOT EXISTS blocks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT, ts REAL, expires REAL, reason TEXT, alert_id INTEGER, by TEXT, backend TEXT,
  active INTEGER DEFAULT 1, result TEXT
);
CREATE INDEX IF NOT EXISTS idx_blocks_ip_active ON blocks(ip, active);
CREATE INDEX IF NOT EXISTS idx_blocks_active_ts ON blocks(active, ts);
CREATE INDEX IF NOT EXISTS idx_blocks_ts ON blocks(ts);
CREATE TABLE IF NOT EXISTS pending_blocks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, ip TEXT, reason TEXT, alert_id INTEGER, severity INTEGER,
  status TEXT DEFAULT 'pending', decided_by TEXT, decided_ts REAL, result TEXT, minutes INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pending_ip_status ON pending_blocks(ip, status);
CREATE INDEX IF NOT EXISTS idx_pending_status_ts ON pending_blocks(status, ts);
CREATE INDEX IF NOT EXISTS idx_pending_ts ON pending_blocks(ts);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS event_stats(
  minute INTEGER, source TEXT, count INTEGER, PRIMARY KEY(minute, source)
);
"""
MAX_SAMPLES = 20


class Storage:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)
            # 이전 버전에서 만든 DB 는 그 자리에서 칸을 더한다 (minutes: 승인하면 적용할 격리·차단 시간, 없으면 기본값)
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(pending_blocks)").fetchall()}
            if "minutes" not in cols:
                self.db.execute("ALTER TABLE pending_blocks ADD COLUMN minutes INTEGER")
            self.db.commit()

    def _x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def _q(self, sql, args=()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    # ---------------------------------------------------------------- alerts
    def insert_alert(self, a: Alert) -> int:
        cur = self._x(
            "INSERT INTO alerts(ts,last_ts,rule_id,title,severity,category,mitre,src_ip,user,host,source,"
            "description,count,samples,block) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a.ts, a.ts, a.rule_id, a.title, a.severity, a.category, a.mitre, a.src_ip, a.user, a.host,
             a.source, a.description, a.count, json.dumps(a.samples[-MAX_SAMPLES:], ensure_ascii=False),
             int(a.block)))
        return cur.lastrowid

    def bump_alert(self, alert_id: int, a: Alert):
        """억제 시간 안에 같은 경보가 다시 나면 새로 만들지 않고 횟수만 늘린다."""
        with self.lock:
            row = self.db.execute("SELECT samples,count FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not row:
                return
            samples = json.loads(row["samples"] or "[]")
            for s in a.samples:
                if s not in samples:
                    samples.append(s)
            samples = samples[-MAX_SAMPLES:]
            # 임계치형 경보는 a.count 가 창 안의 누적치이므로 큰 값을 유지
            new_count = max(row["count"] + 1, a.count)
            self.db.execute("UPDATE alerts SET last_ts=?, count=?, samples=?, description=? WHERE id=?",
                            (a.ts, new_count, json.dumps(samples, ensure_ascii=False), a.description, alert_id))
            self.db.commit()

    @staticmethod
    def _row(r: dict) -> dict:
        r["samples"] = json.loads(r.get("samples") or "[]")
        r["llm_result"] = json.loads(r["llm_result"]) if r.get("llm_result") else None
        r["block"] = bool(r.get("block"))
        return r

    def get_alert(self, alert_id: int) -> dict | None:
        rows = self._q("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return self._row(rows[0]) if rows else None

    def list_alerts(self, limit=200, min_severity=1, status=None, since=0.0) -> list[dict]:
        sql = "SELECT * FROM alerts WHERE severity>=? AND last_ts>=?"
        args: list = [min_severity, since]
        if status and status != "all":
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY last_ts DESC LIMIT ?"
        args.append(limit)
        return [self._row(r) for r in self._q(sql, args)]

    def set_status(self, alert_id: int, status: str):
        self._x("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def set_llm(self, alert_id: int, status: str, result: dict | None = None):
        self._x("UPDATE alerts SET llm_status=?, llm_result=? WHERE id=?",
                (status, json.dumps(result, ensure_ascii=False) if result is not None else None, alert_id))

    def pending_llm(self, since: float, limit: int = 200) -> list[dict]:
        """재시작 전에 분석을 못 끝낸 경보 (대기·분석 중·오류). 등급 높은 것, 최근 것부터."""
        return self._q("SELECT id, severity, llm_status, llm_result FROM alerts WHERE last_ts>=? AND "
                       "llm_status IN ('queued','running','error') ORDER BY severity DESC, last_ts DESC LIMIT ?",
                       (since, limit))

    def related_alerts(self, alert: dict, since: float, limit: int = 8) -> list[dict]:
        """같은 출발지 IP(없으면 같은 계정·호스트)의 다른 경보. LLM 에 맥락으로 준다."""
        if alert.get("src_ip"):
            cond, args = "src_ip=?", [alert["src_ip"]]
        elif alert.get("user"):
            cond, args = "user=? AND host=? AND src_ip IS NULL", [alert["user"], alert.get("host")]
        else:
            return []
        return self._q("SELECT id, rule_id, severity, category, count, status, last_ts FROM alerts WHERE " + cond
                       + " AND id!=? AND last_ts>=? ORDER BY last_ts DESC LIMIT ?",
                       (*args, alert.get("id") or 0, since, limit))

    def rule_history(self, rule_id: str, since: float) -> dict:
        """이 규칙의 경보를 담당자가 과거에 어떻게 처리했는지 (오탐 처리 몇 건, 확인·종결 몇 건)."""
        rows = self._q("SELECT status, COUNT(*) c FROM alerts WHERE rule_id=? AND last_ts>=? GROUP BY status",
                       (rule_id, since))
        return {r["status"]: r["c"] for r in rows}

    def iter_alerts(self, since: float = 0.0, batch: int = 500):
        """오래된 것부터 모든 경보를 차례로 (학습 자료 내보내기용)."""
        last = 0
        while True:
            rows = self._q("SELECT * FROM alerts WHERE id>? AND last_ts>=? ORDER BY id LIMIT ?", (last, since, batch))
            if not rows:
                return
            for r in rows:
                yield self._row(r)
            last = rows[-1]["id"]

    def severity_counts(self, since: float) -> dict:
        rows = self._q("SELECT severity, COUNT(*) c FROM alerts WHERE last_ts>=? AND status!='closed' "
                       "GROUP BY severity", (since,))
        return {str(r["severity"]): r["c"] for r in rows}

    def top_ips(self, since: float, n=10) -> list[dict]:
        return self._q("SELECT src_ip ip, COUNT(*) alerts, SUM(count) events, MAX(severity) max_sev "
                       "FROM alerts WHERE last_ts>=? AND src_ip IS NOT NULL GROUP BY src_ip "
                       "ORDER BY max_sev DESC, events DESC LIMIT ?", (since, n))

    def alert_digest(self, since: float) -> list[dict]:
        return self._q("SELECT title, rule_id, MAX(severity) severity, COUNT(*) alerts, SUM(count) events, "
                       "GROUP_CONCAT(DISTINCT src_ip) ips, GROUP_CONCAT(DISTINCT host) hosts, "
                       "SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) open_alerts "
                       "FROM alerts WHERE last_ts>=? GROUP BY rule_id, title ORDER BY severity DESC, events DESC "
                       "LIMIT 60", (since,))

    # ---------------------------------------------------------------- blocks
    def add_block(self, ip, expires, reason, alert_id, by, backend, active, result) -> int:
        return self._x("INSERT INTO blocks(ip,ts,expires,reason,alert_id,by,backend,active,result) "
                       "VALUES(?,?,?,?,?,?,?,?,?)",
                       (ip, time.time(), expires, reason, alert_id, by, backend, int(active), result)).lastrowid

    def deactivate_block(self, ip: str, result: str):
        self._x("UPDATE blocks SET active=0, result=result || ' / ' || ? WHERE ip=? AND active=1", (result, ip))

    def active_blocks(self) -> list[dict]:
        return self._q("SELECT * FROM blocks WHERE active=1 ORDER BY ts DESC")

    def is_blocked(self, ip: str, exact: bool = False) -> bool:
        """차단 중인가. IPv6 는 /64 대역으로 막을 수 있으므로, 주소 하나를 물으면 그 주소의 /64 차단도 함께 본다
        (exact=True 면 적힌 문자열 그대로만 비교)."""
        if self._q("SELECT 1 FROM blocks WHERE ip=? AND active=1 LIMIT 1", (ip,)):
            return True
        if exact or not isinstance(ip, str) or ":" not in ip or "/" in ip:
            return False
        try:
            net = str(ipaddress.ip_network(ip.strip() + "/64", strict=False))
        except ValueError:
            return False
        return bool(self._q("SELECT 1 FROM blocks WHERE ip=? AND active=1 LIMIT 1", (net,)))

    def list_blocks(self, limit=100) -> list[dict]:
        return self._q("SELECT * FROM blocks ORDER BY ts DESC LIMIT ?", (limit,))

    # ---------------------------------------------------------------- 차단 승인 대기열
    def add_pending(self, ip, reason, alert_id, severity, minutes: int | None = None) -> int | None:
        """minutes: 승인하면 적용할 시간(분). None 이면 승인할 때 기본값을 쓴다."""
        with self.lock:
            if self.db.execute("SELECT 1 FROM pending_blocks WHERE ip=? AND status='pending'", (ip,)).fetchone():
                return None  # 이미 승인 대기 중
            cur = self.db.execute("INSERT INTO pending_blocks(ts,ip,reason,alert_id,severity,minutes) "
                                  "VALUES(?,?,?,?,?,?)", (time.time(), ip, reason[:300], alert_id, severity, minutes))
            self.db.commit()
            return cur.lastrowid

    def get_pending(self, pid: int) -> dict | None:
        rows = self._q("SELECT * FROM pending_blocks WHERE id=?", (pid,))
        return rows[0] if rows else None

    def list_pending(self, status="pending", limit=200) -> list[dict]:
        if status == "all":
            return self._q("SELECT * FROM pending_blocks ORDER BY ts DESC LIMIT ?", (limit,))
        return self._q("SELECT * FROM pending_blocks WHERE status=? ORDER BY ts DESC LIMIT ?", (status, limit))

    def decide_pending(self, pid: int, status: str, by: str, result: str = "") -> bool:
        cur = self._x("UPDATE pending_blocks SET status=?, decided_by=?, decided_ts=?, result=? "
                      "WHERE id=? AND status='pending'", (status, by, time.time(), result[:300], pid))
        return cur.rowcount == 1

    def claim_pending(self, pid: int, by: str) -> bool:
        """승인 처리를 시작하기 전에 항목을 '처리 중'으로 잡는다. 대기 중일 때만, 단 한 번만 성공한다
        (UPDATE 한 번으로 확인과 변경을 함께 해서 동시에 온 두 요청 가운데 하나만 통과한다)."""
        cur = self._x("UPDATE pending_blocks SET status='processing', decided_by=?, decided_ts=? "
                      "WHERE id=? AND status='pending'", (by, time.time(), pid))
        return cur.rowcount == 1

    def finish_pending(self, pid: int, status: str, by: str, result: str = "") -> bool:
        """claim_pending 으로 잡은 항목의 결과(approved·failed)를 적는다."""
        cur = self._x("UPDATE pending_blocks SET status=?, decided_by=?, decided_ts=?, result=? "
                      "WHERE id=? AND status='processing'", (status, by, time.time(), str(result)[:300], pid))
        return cur.rowcount == 1

    def fail_stale_processing(self, max_age: float) -> int:
        """'처리 중'으로 오래 멈춘 항목(처리 도중 프로그램이 꺼진 경우)을 '실패'로 닫는다.
        명령이 이미 나갔을 수 있으므로 다시 대기로 돌리지 않는다."""
        return self._x("UPDATE pending_blocks SET status='failed', result=? WHERE status='processing' AND decided_ts<?",
                       ("처리 도중 중단됨 - 차단·격리가 실제로 됐는지 확인하세요", time.time() - max_age)).rowcount

    def expire_pending(self, max_age: float) -> int:
        return self._x("UPDATE pending_blocks SET status='expired', decided_ts=? WHERE status='pending' AND ts<?",
                       (time.time(), time.time() - max_age)).rowcount

    # ---------------------------------------------------------------- kv
    def get_kv(self, k: str):
        rows = self._q("SELECT v FROM kv WHERE k=?", (k,))
        return rows[0]["v"] if rows else None

    def set_kv(self, k: str, v: str):
        self._x("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

    # ---------------------------------------------------------------- stats
    def flush_stats(self, counts: dict):
        if not counts:
            return
        with self.lock:
            self.db.executemany(
                "INSERT INTO event_stats(minute,source,count) VALUES(?,?,?) "
                "ON CONFLICT(minute,source) DO UPDATE SET count=count+excluded.count",
                [(m, s, c) for (m, s), c in counts.items()])
            self.db.commit()

    def events_per_minute(self, since_minute: int) -> list[dict]:
        return self._q("SELECT minute, SUM(count) count FROM event_stats WHERE minute>=? GROUP BY minute "
                       "ORDER BY minute", (since_minute,))

    def events_by_source(self, since_minute: int) -> dict:
        rows = self._q("SELECT source, SUM(count) c FROM event_stats WHERE minute>=? GROUP BY source",
                       (since_minute,))
        return {r["source"]: r["c"] for r in rows}

    def purge(self, keep_days: int):
        cut = time.time() - keep_days * 86400
        self._x("DELETE FROM alerts WHERE last_ts<?", (cut,))
        self._x("DELETE FROM event_stats WHERE minute<?", (int(cut // 60),))
        self._x("DELETE FROM blocks WHERE active=0 AND ts<?", (cut,))
        # 처리가 끝난(승인·거부·만료·실패) 승인 요청도 같은 보관 기간으로 지운다. 대기 중인 것은 남긴다.
        self._x("DELETE FROM pending_blocks WHERE status!='pending' AND ts<? AND COALESCE(decided_ts, ts)<?",
                (cut, cut))
