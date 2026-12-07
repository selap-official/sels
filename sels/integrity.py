"""관제 기록 위변조 탐지 (해시 체인).

경보(alerts)와 작업 기록(audit_log)의 각 행을 순서대로 해시 사슬로 묶는다.
  digest(n) = sha256( digest(n-1) | 종류 | 행 id | 행 내용(정렬된 JSON) )
누군가 DB 에서 경보를 지우거나 고치면 그 행부터 사슬이 맞지 않아 verify() 가 찾아낸다.
사슬 자체를 통째로 다시 만들 수도 있으므로, 매일 보고서 메일에 '마지막 확인값'을 넣어 회사 밖(메일함)에 사본을 남긴다.
나중에 그 값을 verify(anchor_seq, anchor_digest) 로 대조하면 사슬을 다시 만든 것까지 드러난다.

- 경보는 바뀌지 않는 칸만 묶는다(발생 횟수·상태·AI 결과는 계속 바뀌므로 제외). 상태 변경은 작업 기록(audit_log)에 남아 함께 묶인다.
- 보관 기간이 지나 정상적으로 지워진 경보는 위변조로 보지 않는다.
- 사슬은 sweep() 이 새 행을 찾아 붙인다 (1분마다).
- 사슬은 한 줄로 이어져 있어 종류별로 따로 자를 수 없다. 그래서 오래된 사슬은 경보 보관 기간과 작업 기록
  보관 기간 가운데 긴 쪽이 지난 것만 정리한다 (prune_expired). 작업 기록을 지우지 않는 설정이면 사슬도 정리하지 않는다.
- 정상 정리는 사슬 기록을 적어도 하나 남긴다. 그래서 '사슬이 비었는데 기록은 있다', '시작 번호가 남은 기록보다
  뒤다' 같은 상태는 위변조로 본다. 누군가 정리한 것처럼 꾸며도, 메일에 남긴 확인값의 기록 시각이 아직 보관 기간
  안인데 그 번호가 사슬에 없으면 드러난다.
"""
from __future__ import annotations

import hashlib
import json
import logging
import socket
import threading
import time
from datetime import datetime

from .models import Alert

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field


class AnchorBody(BaseModel):
    seq: int | None = Field(None, ge=0, le=2 ** 62)
    digest: str | None = Field(None, max_length=200)
    # 메일에 함께 적힌 '기록 시각'(그 번호의 기록이 사슬에 붙은 시각)과 '시작 번호'. 없어도 된다.
    # 기록 시각은 'YYYY-MM-DD HH:MM[:SS]' 또는 'YYYY-MM-DD'(서버 시간대) 또는 초 단위 숫자.
    head_time: str | float | None = None
    start_seq: int | None = Field(None, ge=0, le=2 ** 62)


def parse_time(v) -> float | None:
    """메일에 적힌 시각을 초 단위 숫자로. 비어 있으면 None, 읽을 수 없으면 ValueError."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    t = str(v).strip()
    if not t:
        return None
    try:
        return float(t)
    except ValueError:
        pass
    # 날짜만 적으면 그날 0시로 본다 (가장 이른 시각으로 잡아야 정상 정리를 위변조로 잘못 알리지 않는다)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(t, fmt).timestamp()
        except (ValueError, OverflowError, OSError):
            continue
    raise ValueError("기록 시각은 '2026-01-31 09:00' 처럼 적어 주세요")

log = logging.getLogger("sels.integrity")

GENESIS = "0" * 64
ALERT_COLS = ("id", "ts", "rule_id", "title", "severity", "category", "mitre", "src_ip", "user", "host", "source")
AUDIT_COLS = ("id", "ts", "username", "ip", "action", "target", "detail", "ok")
SOURCES = {"alert": ("alerts", ALERT_COLS), "audit": ("audit_log", AUDIT_COLS)}


def _canon(row: dict) -> str:
    return json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def link(prev: str, kind: str, ref_id: int, row: dict) -> str:
    return hashlib.sha256(f"{prev}|{kind}|{ref_id}|{_canon(row)}".encode("utf-8")).hexdigest()


class IntegrityChain:
    def __init__(self, cfg: dict, conn, lock, engine=None, clock=time.time):
        c = cfg.get("integrity") or {}
        self.enabled = bool(c.get("enabled", True))
        self.interval = float(c.get("interval", 60))
        self.verify_hours = float(c.get("verify_hours", 24))
        self.keep_days = float(cfg.get("retention_days", 90))
        # 작업 기록(감사 로그)은 보관 기간이 따로 있다 (auth.audit_retention_days, 기본 365일, 0 이하면 지우지 않음).
        # AuthStore.purge_audit 와 같은 값을 읽는다.
        try:
            self.audit_keep_days = float((cfg.get("auth") or {}).get("audit_retention_days", 365))
        except (TypeError, ValueError):
            self.audit_keep_days = 365.0
        # 사슬은 두 보관 기간 가운데 긴 쪽이 지나야 정리한다. 작업 기록을 지우지 않으면(0 이하) 사슬도 정리하지 않는다.
        self.chain_keep_days = max(self.keep_days, self.audit_keep_days) if self.audit_keep_days > 0 else 0.0
        self.conn, self.lock, self.engine, self.clock = conn, lock, engine, clock
        self.last_verify: dict | None = None
        self._alerted = False
        with self.lock:
            self.conn.executescript("""
CREATE TABLE IF NOT EXISTS chain(seq INTEGER PRIMARY KEY, ts REAL, kind TEXT, ref_id INTEGER, row_ts REAL,
  digest TEXT, prev TEXT);
CREATE TABLE IF NOT EXISTS chain_meta(k TEXT PRIMARY KEY, v TEXT);
""")
            self.conn.commit()

    # ---------------------------------------------------------------- 내부
    def _meta(self, k: str, default=None):
        r = self.conn.execute("SELECT v FROM chain_meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def _set_meta(self, k: str, v):
        self.conn.execute("INSERT INTO chain_meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

    def _has_table(self, name: str) -> bool:
        return bool(self.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())

    def _fetch(self, kind: str, ref_id: int) -> dict | None:
        table, cols = SOURCES[kind]
        cur = self.conn.execute(f"SELECT {','.join(cols)} FROM {table} WHERE id=?", (ref_id,))
        r = cur.fetchone()
        return dict(zip(cols, tuple(r))) if r else None

    # ---------------------------------------------------------------- 사슬 잇기
    def sweep(self) -> int:
        """아직 사슬에 없는 새 행을 붙인다. 붙인 개수."""
        n = 0
        with self.lock:
            head = self.conn.execute("SELECT digest FROM chain ORDER BY seq DESC LIMIT 1").fetchone()
            prev = head[0] if head else self._meta("start_prev", GENESIS)
            rows = []
            for kind, (table, cols) in SOURCES.items():
                if not self._has_table(table):
                    continue
                last = int(self._meta(f"last_{kind}", 0))
                for r in self.conn.execute(f"SELECT {','.join(cols)} FROM {table} WHERE id>? ORDER BY id LIMIT 5000",
                                           (last,)).fetchall():
                    rows.append((kind, dict(zip(cols, tuple(r)))))
            rows.sort(key=lambda x: (x[1]["ts"] or 0, x[0], x[1]["id"]))
            now = self.clock()
            for kind, row in rows:
                d = link(prev, kind, row["id"], row)
                self.conn.execute("INSERT INTO chain(ts,kind,ref_id,row_ts,digest,prev) VALUES(?,?,?,?,?,?)",
                                  (now, kind, row["id"], row["ts"], d, prev))
                last = int(self._meta(f"last_{kind}", 0))
                if row["id"] > last:
                    self._set_meta(f"last_{kind}", row["id"])
                prev = d
                n += 1
            self.conn.commit()
        return n

    def head(self) -> dict:
        with self.lock:
            r = self.conn.execute("SELECT seq, digest, ts FROM chain ORDER BY seq DESC LIMIT 1").fetchone()
            cnt = self.conn.execute("SELECT COUNT(*) FROM chain").fetchone()[0]
        return {"seq": r[0] if r else 0, "digest": r[1] if r else GENESIS, "ts": r[2] if r else None, "count": cnt}

    # ---------------------------------------------------------------- 검증
    VERIFY_BATCH = 500  # 한 번 잠금을 잡고 읽는 사슬 기록 수

    def _verify_batch(self, after_seq: int) -> list[tuple]:
        """after_seq 다음 사슬 기록 한 묶음과 그 원본 행을 조인 한 번으로 읽는다 (잠금을 잡은 채로 호출).

        반환 [(seq, kind, ref_id, row_ts, digest, prev, 원본 행 dict 또는 None)]
        """
        cols = ["c.seq", "c.kind", "c.ref_id", "c.row_ts", "c.digest", "c.prev"]
        joins, spans, pos = [], {}, len(cols)
        for i, (kind, (table, tcols)) in enumerate(SOURCES.items()):
            if not self._has_table(table):
                continue
            al = f"s{i}"
            joins.append(f" LEFT JOIN {table} {al} ON c.kind='{kind}' AND {al}.id=c.ref_id")
            cols += [f"{al}.{col}" for col in tcols]
            spans[kind] = (pos, tcols)
            pos += len(tcols)
        sql = (f"SELECT {', '.join(cols)} FROM (SELECT seq, kind, ref_id, row_ts, digest, prev FROM chain "
               f"WHERE seq>? ORDER BY seq LIMIT ?) c{''.join(joins)} ORDER BY c.seq")
        out = []
        for r in self.conn.execute(sql, (after_seq, int(self.VERIFY_BATCH))).fetchall():
            r = tuple(r)
            row = None
            span = spans.get(r[1])
            if span:
                start, tcols = span
                vals = r[start:start + len(tcols)]
                if vals[0] is not None:  # id 가 없으면 원본 행이 없는 것
                    row = dict(zip(tcols, vals))
            out.append((*r[:6], row))
        return out

    ANCHOR_SLACK = 3600.0  # 시계 차이를 감안한 여유 (초)

    def _shape_problems(self) -> list[dict]:
        """사슬의 모양이 정상 정리로는 나올 수 없는 상태인지 본다 (잠금을 잡은 채로 호출, sweep 뒤).

        정상 정리(prune)는 남길 기록이 있을 때만 그 앞을 지우므로 사슬 기록이 적어도 하나 남고,
        남은 첫 기록의 번호는 항상 '시작 번호 + 1' 이다.
        """
        out: list[dict] = []
        try:
            start_seq = int(self._meta("start_seq", 0))
        except (TypeError, ValueError):
            return [{"seq": 0, "problem": "사슬의 시작 번호가 숫자가 아님 (사슬 정보가 고쳐짐)"}]
        lo, hi, cnt = tuple(self.conn.execute("SELECT MIN(seq), MAX(seq), COUNT(*) FROM chain").fetchone())
        if not cnt:
            rows = 0
            for table, _cols in SOURCES.values():
                if self._has_table(table):
                    rows += self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            traces = start_seq > 0 or any(int(self._meta(f"last_{k}", 0) or 0) > 0 for k in SOURCES)
            if rows or traces:
                out.append({"seq": start_seq, "problem": "사슬 기록이 통째로 지워짐 (정상 정리는 기록을 적어도 하나 남김)"})
            return out
        if start_seq < 0 or start_seq >= hi:
            out.append({"seq": start_seq, "problem": f"사슬의 시작 번호({start_seq})가 남아 있는 마지막 기록({hi})보다 "
                                                      "뒤에 있음 (사슬 정보가 고쳐짐)"})
        elif lo <= start_seq:
            out.append({"seq": lo, "problem": f"시작 번호({start_seq})보다 앞선 사슬 기록이 있음 "
                                              "(사슬을 지우고 다시 만든 흔적)"})
        return out

    def _prunable(self, row_ts: float, now: float) -> bool:
        """사슬에 row_ts 시각에 붙은 기록이 지금까지 정상 정리로 지워졌을 수 있는가.

        예전 버전은 경보 보관 기간(retention_days)만 지나면 사슬을 정리했다. 지금 규칙(긴 쪽 보관 기간)을 쓰기
        시작한 시각을 chain_meta 에 적어 두고, 그 전에는 예전 규칙으로 지워졌을 수 있다고 본다.
        적어 둔 시각이 없거나 고쳐졌어도 '경보 보관 기간 안의 기록은 지워지지 않는다'는 가장 느슨한 규칙은 남는다.
        """
        slack = self.ANCHOR_SLACK
        try:
            since = float(self._meta("prune_rule_since", "") or now)
        except (TypeError, ValueError):
            since = now
        since = min(max(since, 0.0), now)
        if row_ts + slack < since - self.keep_days * 86400:       # 예전 규칙으로 지워졌을 수 있다
            return True
        if self.chain_keep_days > 0 and row_ts + slack < now - self.chain_keep_days * 86400:
            return True
        return False

    def verify(self, anchor_seq: int | None = None, anchor_digest: str | None = None,
               anchor_time: float | None = None, anchor_start: int | None = None) -> dict:
        """사슬을 처음부터 다시 계산한다. 첫 번째로 맞지 않는 곳을 알려 준다.

        anchor_seq·anchor_digest: 메일에 남긴 확인값. anchor_time: 메일에 함께 적힌 그 기록의 시각(초),
        anchor_start: 그때의 시작 번호. 뒤의 둘은 없어도 되지만, 있으면 정리한 것처럼 꾸민 삭제를 가려낸다.
        반환의 state: ok(이상 없음) | tampered(위변조 의심) | unverified(사슬은 맞지만 메일 확인값은 대조하지 못함)
        """
        self.sweep()
        problems: list[dict] = []
        checked = 0
        anchor_ok = None
        prev, last_seq, started = GENESIS, 0, False
        with self.lock:
            problems.extend(self._shape_problems())
        while len(problems) < 50:
            # 한 묶음만 잠금 안에서 읽고(사슬 + 원본 행을 한 번의 조인으로), 해시 계산은 잠금을 풀고 한다.
            # 사슬이 길어도 경보 수집·화면 조회가 검사 내내 멈추지 않는다.
            with self.lock:
                start_prev = self._meta("start_prev", GENESIS)
                start_seq = int(self._meta("start_seq", 0))
                # 검사 도중 오래된 사슬이 정리(prune)되어 읽던 자리보다 앞서 갔으면 새 시작점부터 잇는다
                if not started or start_seq > last_seq:
                    prev, last_seq, started = start_prev, start_seq, True
                batch = self._verify_batch(last_seq)
                # 보관 기간 기준은 묶음을 읽은 '지금' 으로 잡는다 (검사 도중 정리된 경보를 위변조로 보지 않게)
                now = self.clock()
                expired_cut = now - self.keep_days * 86400
                # 작업 기록은 자기 보관 기간이 지난 것만 정상 삭제로 본다 (0 이하면 지우지 않는 설정이라 예외 없음)
                audit_cut = now - self.audit_keep_days * 86400 if self.audit_keep_days > 0 else float("-inf")
            if not batch:
                break
            for seq, kind, ref_id, row_ts, digest, stored_prev, row in batch:
                checked += 1
                if seq != last_seq + 1:
                    problems.append({"seq": seq, "problem": f"사슬 기록 {last_seq + 1}~{seq - 1} 번이 지워짐"})
                last_seq = seq
                if stored_prev != prev:
                    problems.append({"seq": seq, "problem": "사슬 연결이 끊김 (사슬 기록이 고쳐짐)"})
                if row is None:
                    if kind == "alert" and (row_ts or 0) < expired_cut:
                        pass  # 보관 기간이 지나 정상 삭제
                    elif kind == "audit" and row_ts is not None and row_ts < audit_cut:
                        pass  # 작업 기록 보관 기간(auth.audit_retention_days)이 지나 정상 삭제
                    else:
                        what = "경보" if kind == "alert" else "작업 기록"
                        problems.append({"seq": seq, "kind": kind, "ref_id": ref_id, "problem": f"{what} #{ref_id} 가 지워짐"})
                elif link(stored_prev, kind, ref_id, row) != digest:
                    what = "경보" if kind == "alert" else "작업 기록"
                    problems.append({"seq": seq, "kind": kind, "ref_id": ref_id, "problem": f"{what} #{ref_id} 내용이 고쳐짐"})
                prev = digest
                if anchor_seq is not None and seq == int(anchor_seq):
                    anchor_ok = (digest == (anchor_digest or "").strip().lower())
                if len(problems) >= 50:
                    break
        anchor_note = None
        if anchor_seq is not None or anchor_start is not None:
            with self.lock:
                try:
                    pruned_upto = int(self._meta("start_seq", 0))
                except (TypeError, ValueError):
                    pruned_upto = 0
                now = self.clock()
                prunable = self._prunable(float(anchor_time), now) if anchor_time is not None else None
            # 시작 번호는 정리할 때마다 커지기만 한다. 메일에 적힌 값보다 작아졌으면 사슬을 처음부터 다시 만든 것이다.
            if anchor_start is not None and int(anchor_start) > pruned_upto:
                problems.append({"seq": pruned_upto, "problem": f"사슬의 시작 번호({pruned_upto})가 메일에 적힌 시작 번호"
                                                                  f"({int(anchor_start)})보다 작음 (사슬을 다시 만든 흔적)"})
        if anchor_seq is not None:
            if anchor_ok is None:
                if 0 < int(anchor_seq) <= pruned_upto:
                    if prunable is False:
                        # 메일에 적힌 기록 시각이 아직 보관 기간 안이다. 정상 정리로는 지워질 수 없는 기록이 없다.
                        problems.append({"seq": anchor_seq, "problem":
                                         f"메일에 남긴 확인값(번호 {int(anchor_seq)})의 기록이 보관 기간 안인데 사슬에서 "
                                         "지워짐 (정리한 것처럼 꾸민 삭제 의심)"})
                    elif prunable is None:
                        # 보관 기간이 지나 정리된 구간일 수 있지만, 기록 시각을 몰라 정상 정리인지 가릴 수 없다.
                        anchor_note = (f"메일에 남긴 확인값(번호 {int(anchor_seq)})은 보관 기간이 지나 정리된 구간이라 "
                                       f"확인할 수 없습니다. 번호 {pruned_upto + 1} 이후의 확인값으로 대조하세요. "
                                       "메일에 함께 적힌 '기록 시각'을 넣으면 정상 정리인지도 가려냅니다.")
                    else:
                        # 보관 기간이 지나 사슬에서 정리된 구간의 확인값. 다르다는 뜻이 아니라 대조할 기록이 남아 있지 않다.
                        anchor_note = (f"메일에 남긴 확인값(번호 {int(anchor_seq)})은 보관 기간이 지나 정리된 구간이라 "
                                       f"확인할 수 없습니다. 번호 {pruned_upto + 1} 이후의 확인값으로 대조하세요.")
                else:
                    problems.append({"seq": anchor_seq, "problem": "메일에 남긴 확인값의 번호가 사슬에 없음"})
            elif not anchor_ok:
                problems.append({"seq": anchor_seq, "problem": "메일에 남긴 확인값과 다름 (사슬을 다시 만든 흔적)"})
        # 확인값을 넣었는데 대조하지 못했으면 '이상 없음'이 아니라 '대조 불가'로 알린다
        state = "tampered" if problems else ("unverified" if anchor_seq is not None and anchor_ok is not True else "ok")
        res = {"ok": not problems, "state": state, "checked": checked, "problems": problems, "ts": self.clock(),
               "anchor_ok": anchor_ok, "anchor_note": anchor_note}
        self.last_verify = res
        if problems and not self._alerted:
            self._alerted = True
            self._raise(problems)
        if not problems:
            self._alerted = False
        return res

    def _raise(self, problems: list[dict]):
        if self.engine is None:
            return
        desc = ("관제 기록(경보·작업 기록)이 지워지거나 고쳐진 흔적이 있습니다. 관제 서버에 누군가 침입했을 수 있습니다. "
                "관제 서버 접속 기록을 확인하고 백업과 비교하세요. " + " / ".join(p["problem"] for p in problems[:10]))
        self.engine.raise_alert(Alert(rule_id="soc.integrity", title="관제 기록 위변조 의심", severity=4,
                                      category="defense-evasion", mitre="T1070", src_ip=None, user=None,
                                      host=socket.gethostname(), source="soc", description=desc))

    # ---------------------------------------------------------------- 메일 확인값
    def anchor_text(self) -> str:
        """일일 보고서 메일에 넣을 문구 (회사 밖에 사본을 남기는 용도)."""
        self.sweep()
        h = self.head()
        when = datetime.fromtimestamp(self.clock()).strftime("%Y-%m-%d %H:%M")
        with self.lock:
            try:
                start_seq = int(self._meta("start_seq", 0))
            except (TypeError, ValueError):
                start_seq = 0
        # 기록 시각: 이 번호의 기록이 사슬에 붙은 시각. 시작 번호: 지금까지 정리된 마지막 번호.
        # 둘 다 회사 밖(메일함)에 남겨 두어, 누군가 '보관 기간이 지나 정리된 것'처럼 꾸며 지워도 가려낼 수 있게 한다.
        head_at = datetime.fromtimestamp(h["ts"]).strftime("%Y-%m-%d %H:%M:%S") if h.get("ts") else "-"
        return (f"관제 기록 확인값 ({when} 기준, 번호 {h['seq']}): {h['digest']}\n"
                f"기록 시각 {head_at} · 시작 번호 {start_seq}\n"
                "이 메일을 지우지 말고 보관하세요. 나중에 '운영 관리 → 감시·백업 → 기록 위변조 검사'에 이 번호와 값을 넣으면 "
                "그동안 관제 기록이 고쳐졌는지 확인할 수 있습니다. 확인값 칸에 위 두 줄을 그대로 붙여 넣어도 됩니다.")

    # ---------------------------------------------------------------- 오래된 사슬 정리
    def prune(self, before_ts: float) -> int:
        """before_ts 보다 오래된 사슬 기록을 지우고, 남은 첫 기록의 prev 를 시작점으로 저장한다.

        남길 기록(before_ts 이후에 붙은 것)이 하나도 없으면 아무것도 지우지 않는다. 그래서 정리 뒤에도 사슬 기록은
        적어도 하나 남는다 (verify 가 '사슬이 비었다'를 위변조로 볼 수 있는 근거).
        """
        with self.lock:
            first_keep = self.conn.execute("SELECT seq, prev FROM chain WHERE ts>=? ORDER BY seq LIMIT 1",
                                           (before_ts,)).fetchone()
            if not first_keep:
                return 0
            n = self.conn.execute("DELETE FROM chain WHERE seq<?", (first_keep[0],)).rowcount
            if n:
                self._set_meta("start_prev", first_keep[1])
                self._set_meta("start_seq", first_keep[0] - 1)
                self._set_meta("last_prune", json.dumps({"ts": self.clock(), "removed": n,
                                                         "start_seq": first_keep[0] - 1}))
            self.conn.commit()
        return n

    def prune_expired(self, now: float | None = None) -> int:
        """보관 기간이 지난 사슬 기록을 정리한다 (주기적인 정리 작업에서 부른다).

        사슬은 한 줄이라 경보 부분만 먼저 자를 수 없다. 경보 보관 기간(retention_days)과 작업 기록 보관 기간
        (auth.audit_retention_days) 가운데 긴 쪽이 지난 것만 지운다. 그래야 아직 보관 중인 작업 기록이 사슬 밖에
        놓여 고치거나 지워도 모르는 일이 없다. 작업 기록을 지우지 않는 설정(0 이하)이면 사슬도 정리하지 않는다.
        그 사이 보관 기간이 지나 지워진 경보는 사슬에 번호만 남고, verify 가 정상 삭제로 본다.
        """
        now = self.clock() if now is None else now
        with self.lock:
            if self._meta("prune_rule_since") is None:  # 이 규칙을 쓰기 시작한 시각 (그 전의 정리는 예전 규칙)
                self._set_meta("prune_rule_since", now)
                self.conn.commit()
        if self.chain_keep_days <= 0:
            return 0
        return self.prune(now - self.chain_keep_days * 86400)

    # ---------------------------------------------------------------- 실행
    def status(self) -> dict:
        with self.lock:
            try:
                last_prune = json.loads(self._meta("last_prune", "") or "null")
            except ValueError:
                last_prune = None
        return {"enabled": self.enabled, "head": self.head(), "last_verify": self.last_verify,
                "chain_keep_days": self.chain_keep_days, "last_prune": last_prune}

    def start(self):
        if self.enabled:
            threading.Thread(target=self._loop, name="integrity", daemon=True).start()

    def _loop(self):
        last_verify = 0.0
        while True:
            time.sleep(self.interval)
            try:
                self.sweep()
                if time.time() - last_verify > self.verify_hours * 3600:
                    last_verify = time.time()
                    self.verify()
            except Exception as e:  # noqa: BLE001
                log.exception("기록 무결성 처리 오류: %s", e)


def register(app, chain: IntegrityChain, deps: dict):
    V, AD, audit = deps["V"], deps["AD"], deps["audit"]

    @app.get("/api/integrity", dependencies=V)
    def integrity_status():
        return chain.status()

    @app.post("/api/integrity/verify", dependencies=AD)
    def integrity_verify(request: Request, body: AnchorBody | None = None):
        b = body or AnchorBody()
        try:
            when = parse_time(b.head_time)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        res = chain.verify(b.seq, b.digest, when, b.start_seq)
        audit(request, "integrity.verify", "", {"ok": res["ok"], "state": res["state"],
                                                "problems": len(res["problems"])}, True)
        return res
