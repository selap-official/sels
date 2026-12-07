#!/usr/bin/env python3
"""학습 자료 내보내기: 담당자가 확인한 경보를 미세 조정(fine-tuning)용 JSONL 로 만든다.

    python tools/export_training.py                  # data/training/sels_train.jsonl
    python tools/export_training.py --days 90 --out my.jsonl
    python tools/export_training.py --stats          # 파일을 만들지 않고 몇 건이 나오는지만 본다

무엇을 내보내는가
  - AI 분석이 끝났고(llm_status=done), 담당자가 처리 상태를 정한 경보만 쓴다.
      '확인함'·'종결'  → 정답의 likely_false_positive 는 false. 나머지 항목(요약, 권장 조치 등)은
                         그때 AI 가 쓴 답을 그대로 쓴다.
      '오탐' 처리      → 정답 전체를 오탐에 맞게 고친다. likely_false_positive 만 true 로 바꾸면
                         '등급 높음 + 즉시 차단'과 '오탐'이 한 답에 같이 들어가 앞뒤가 맞지 않기 때문이다.
                           severity            → low
                           recommended_actions → 차단이 아니라 '정상 작업인지 확인 → 오탐 표시 → 예외 검토'
                           AI 가 공격이라고 답했던 경우에는 summary·success_likelihood·impact 도
                           오탐에 맞는 고정 문장(규칙 안내의 '정상일 수 있는 경우' 포함)으로 바꾸고
                           meta.relabelled 를 true 로 적는다.
                         이렇게 고친 예시가 싫으면 --exclude-disputed-fp 로 뺄 수 있다
                         (AI 도 오탐이라고 답했던 경보만 남는다).
    - AI 는 오탐이라고 했는데 담당자가 '확인함'·'종결'(실제 대응)로 처리한 경보는 뺀다. 요약이 오탐을
      전제로 쓰여 있어 표시만 바꾸면 앞뒤가 맞지 않고, 고쳐 쓸 근거도 없기 때문이다.
    즉 이 자료의 품질은 '담당자가 답을 읽고 맞다고 본 경보만 확인/종결 처리했는가'에 달려 있다.
    답이 틀렸던 경보는 대시보드에서 '미처리'로 두거나 --exclude-ids 로 빼고 내보내는 것이 좋다.
  - AI 답에 품질 경고(한국어 아님, 로그에 없는 IP 언급, 조작 시도 보정)가 붙었던 경보는 뺀다.
  - 한 줄이 한 예시이고, 형식은 {"messages": [system, user, assistant]} 이다.
    입력(system·user)은 SelS 가 실제로 모델에 보내는 것과 같은 형식으로 다시 만든다.

개인정보
  - 기본으로 가린다: 공인 IP 는 198.18.x.x, 사내 IP 는 10.200.x.x 로, 호스트 이름·계정·메일 주소는
    host-1, user-1 같은 이름으로 바꾼다 (같은 값은 같은 이름으로). --no-mask 로 끌 수 있다.
  - 원본 로그의 그 밖의 내용(URL 경로, 명령줄 등)은 그대로 들어간다. 파일을 밖으로 내보내기 전에
    직접 열어서 확인해야 한다.
  - 이 도구는 파일만 만들고 어디로도 전송하지 않는다. DB 는 읽기 전용으로 연다.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from sels.llm import ANALYZE_SCHEMA, ANALYZE_SYSTEM, Analyzer, looks_korean  # noqa: E402
from sels.models import sev_value  # noqa: E402
from sels.playbook import is_internal, lookup  # noqa: E402

KEYS = list(ANALYZE_SCHEMA["properties"])
LABELS = {"false_positive": True, "ack": False, "closed": False}
COMMON_NAMES = {"root", "admin", "administrator", "system", "guest", "nobody", "www-data", "apache", "nginx",
                "localhost", "unknown", "-", "user", "test"}
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# IPv4 를 감싼 주소(::ffff:192.168.1.5)는 점으로 끝나는 부분까지 한 덩어리로 잡는다 (앞부분 '::ffff:192' 만 잡지 않게)
_IPV6 = re.compile(r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}(?![\d.])|[0-9A-Fa-f]{0,4})"
                   r"(?![0-9A-Za-z:]|\.\d)")
# 정답에서 값이 정해져 있는 항목 (가리지 않는다. 계정 이름이 low 여도 severity 는 그대로여야 한다)
ENUM_FIELDS = ("severity", "mitre_attack", "likely_false_positive", "confidence")
# 경보에서 로그·바깥 입력으로부터 온 글이 들어가는 항목
ALERT_TEXT_FIELDS = ("title", "host", "user", "src_ip", "description")
# 오탐으로 처리된 경보의 정답에 넣는 고정 문장 (차단을 권하지 않는다)
FP_SEVERITY = "low"
FP_ACTIONS = ["바로 차단하지 말고, 담당자나 해당 사용자가 한 정상 작업인지 먼저 확인합니다.",
              "정상 작업으로 확인되면 이 경보를 오탐으로 표시합니다.",
              "같은 경보가 되풀이되면 이 대상을 규칙의 예외(허용 목록)로 등록할지 검토합니다."]
FP_SUMMARY = "탐지 규칙에 걸렸지만 공격으로 볼 근거가 부족하고, 평소 업무에서 생기는 정상 활동일 가능성이 높습니다."
FP_SUCCESS = "공격으로 볼 근거가 없어 성공 여부를 따질 대상이 아닙니다."
FP_IMPACT = "정상 활동이라면 피해는 없습니다. 같은 경보가 계속 쌓이면 실제 공격 경보를 놓칠 수 있습니다."
DISPUTED = "담당자 판단과 AI 답이 어긋남"
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class Masker:
    """같은 값은 항상 같은 가명으로 바꾼다 (한 예시 안에서 입력과 정답이 서로 맞도록)."""

    def __init__(self):
        self.ips: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self.aliases: set[str] = set()
        self.n_pub = self.n_int = 0

    def ip(self, m: re.Match) -> str:
        """IPv4·IPv6 주소를 가명 주소로. 사내 주소는 사내 대역(10.200.x.x, fd00:200::x)으로,
        공인 주소는 문서·시험용 대역(198.18.x.x, 2001:db8::x)으로 바꿔 사내/외부 구분은 남긴다."""
        v = m.group(0)
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return v                     # 10:00:00 같은 시각, MAC 주소 등 주소가 아닌 것
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped            # IPv4 를 감싼 주소는 안의 IPv4 와 같은 장비다 → 같은 가명(IPv4)으로 바꾼다
        if a.is_loopback or a.is_unspecified or a.is_multicast or v in self.aliases:
            return v                     # 이미 가명으로 바꾼 주소는 다시 바꾸지 않는다 (같은 글을 두 번 거쳐도 같게)
        key = str(a)
        if key not in self.ips:
            internal = is_internal(key)
            if internal:
                self.n_int += 1
                n = self.n_int
            else:
                self.n_pub += 1
                n = self.n_pub
            if a.version == 6:
                alias = f"fd00:200::{n:x}" if internal else f"2001:db8::{n:x}"
            else:
                alias = f"10.200.{(n >> 8) & 255}.{n & 255}" if internal else f"198.18.{(n >> 8) & 255}.{n & 255}"
            self.ips[key] = alias
            self.aliases.add(alias)
        return self.ips[key]

    def name(self, value: str, prefix: str) -> str:
        key = prefix + ":" + value.lower()
        if key not in self.names:
            self.names[key] = f"{prefix}-{sum(1 for k in self.names if k.startswith(prefix + ':')) + 1}"
        return self.names[key]

    def apply(self, text: str, host: str | None, user: str | None) -> str:
        for value, prefix in ((host, "host"), (user, "user")):
            v = (value or "").strip()
            if len(v) >= 3 and v.lower() not in COMMON_NAMES:
                alias = self.name(v, prefix)
                text = re.sub(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-])", alias, text, flags=re.I)
        text = _EMAIL.sub("user@example.com", text)
        return _IPV4.sub(self.ip, _IPV6.sub(self.ip, text))

    def value(self, v, host: str | None, user: str | None, skip=()):
        """dict·list 안의 문자열 값만 가린다. 키와 skip 에 든 항목(등급처럼 값이 정해진 것)은 건드리지 않는다.

        JSON 으로 만든 글 전체에 apply 를 돌리면 계정·호스트 이름이 low, true, summary 같은 낱말일 때
        키나 정해진 값, JSON 문법까지 바뀐다. 그래서 JSON 으로 만들기 전에 값만 바꾼다."""
        if isinstance(v, str):
            return self.apply(v, host, user)
        if isinstance(v, dict):
            return {k: (x if k in skip else self.value(x, host, user, skip)) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [self.value(x, host, user, skip) for x in v]
        return v

    def alert(self, a: dict) -> dict:
        """경보에서 로그에서 온 글(제목·호스트·계정·주소·탐지 근거·표본)만 가린 사본.
        규칙 id, 분류, 로그 출처, 등급처럼 탐지 엔진이 정한 값은 그대로 둔다."""
        host, user = a.get("host"), a.get("user")
        out = dict(a)
        for k in ALERT_TEXT_FIELDS:
            if isinstance(a.get(k), str):
                out[k] = self.apply(a[k], host, user)
        out["samples"] = [self.apply(s if isinstance(s, str) else str(s), host, user) for s in (a.get("samples") or [])]
        return out


def open_db(path: str) -> sqlite3.Connection:
    uri = "file:" + os.path.abspath(path).replace("\\", "/") + "?mode=ro"
    db = sqlite3.connect(uri, uri=True)
    db.row_factory = sqlite3.Row
    return db


def iter_alerts(db: sqlite3.Connection, since: float):
    last = 0
    while True:
        rows = db.execute("SELECT * FROM alerts WHERE id>? AND last_ts>=? ORDER BY id LIMIT 500", (last, since)).fetchall()
        if not rows:
            return
        for r in rows:
            a = dict(r)
            try:
                a["samples"] = json.loads(a.get("samples") or "[]")
                a["llm_result"] = json.loads(a["llm_result"]) if a.get("llm_result") else None
            except ValueError:
                a["samples"], a["llm_result"] = [], None
            yield a
        last = rows[-1]["id"]


def skip_reason(a: dict, labels: set, exclude: set, exclude_disputed_fp: bool = False) -> str | None:
    if a["id"] in exclude:
        return "직접 제외"
    if a.get("status") not in labels:
        return "담당자 처리 상태 없음(미처리)" if a.get("status") == "open" else "선택하지 않은 처리 상태"
    r = a.get("llm_result")
    if a.get("llm_status") != "done" or not isinstance(r, dict):
        return "AI 분석 결과 없음"
    if r.get("guard_note") or r.get("unverified") or r.get("injection_suspected"):
        return "AI 답에 품질 경고가 붙음"
    if not looks_korean(str(r.get("summary") or "")) or not r.get("recommended_actions"):
        return "AI 답이 불완전함"
    said_fp = bool(r.get("likely_false_positive"))
    if said_fp and not LABELS[a["status"]]:
        return DISPUTED + " (AI 는 오탐, 담당자는 실제 대응)"
    if exclude_disputed_fp and LABELS[a["status"]] and not ai_agreed_fp(r):
        return DISPUTED + " (AI 는 공격, 담당자는 오탐)"
    return None


def ai_agreed_fp(r: dict) -> bool:
    """AI 도 오탐이라고 답했는지 (오탐 표시와 낮은 등급이 함께 있을 때만 앞뒤가 맞는 답으로 본다)."""
    return bool(r.get("likely_false_positive")) and sev_value(r.get("severity"), 4) <= 2


def false_positive_answer(a: dict, answer: dict) -> tuple[dict, bool]:
    """오탐으로 처리된 경보의 정답을 앞뒤가 맞게 고친다. (정답, 문장까지 바꿨는지)

    등급은 낮음, 권고는 차단이 아니라 확인·오탐 표시·예외 검토로 바꾼다. AI 가 공격이라고 썼던 답은
    요약·성공 가능성·영향도 오탐에 맞는 고정 문장으로 바꾼다 (AI 도 오탐이라고 본 답은 그 문장을 살린다)."""
    out = dict(answer)
    agreed = ai_agreed_fp(answer)
    out["likely_false_positive"] = True
    out["severity"] = FP_SEVERITY
    out["recommended_actions"] = list(FP_ACTIONS)
    if not agreed:
        pb, basis = lookup(a.get("rule_id"), a.get("category"))
        hint = f" 이 규칙은 다음과 같은 정상 활동을 잡을 수 있습니다: {pb['fp']}" if basis != "default" and pb.get("fp") else ""
        out["summary"] = FP_SUMMARY + hint
        out["success_likelihood"] = FP_SUCCESS
        out["impact"] = FP_IMPACT
        out["confidence"] = 0.7
    return out, not agreed


def build_example(an: Analyzer, a: dict, mask: Masker | None, with_meta: bool) -> dict:
    nonce = secrets.token_hex(8)
    system = ANALYZE_SYSTEM.replace("{BEGIN}", f"<<LOG_{nonce}>>").replace("{END}", f"<<END_LOG_{nonce}>>")
    # 가릴 때는 경보의 값을 먼저 가린 뒤 프롬프트를 만든다. 다 만든 프롬프트 전체를 글자 바꾸기로 가리면
    # 계정·호스트 이름이 auth, web 같은 낱말일 때 규칙 id 나 로그 출처 같은 고정 값까지 바뀐다.
    user = an.build_prompt(mask.alert(a) if mask is not None else a, nonce)
    if mask is not None:
        # 미리 풀어 본 내용(Base64 를 푼 글)에는 가리기 전의 주소·이름이 다시 나올 수 있다.
        # 로그가 들어가는 '신뢰할 수 없는 데이터' 구역만 한 번 더 가린다 (고정 값이 있는 위쪽은 건드리지 않는다).
        begin, end = f"<<LOG_{nonce}>>\n", f"\n<<END_LOG_{nonce}>>"
        i, j = user.find(begin), user.rfind(end)
        if 0 <= i < j:
            i += len(begin)
            user = user[:i] + mask.apply(user[i:j], a.get("host"), a.get("user")) + user[j:]
    r = a["llm_result"]
    answer = {k: r.get(k) for k in KEYS}
    relabelled = False
    if LABELS[a["status"]]:
        answer, relabelled = false_positive_answer(a, answer)
    else:
        answer["likely_false_positive"] = False
    if mask is not None:
        # 정답은 JSON 으로 만들기 전에 값만 가린다 (키·정해진 값·JSON 문법은 그대로)
        answer = mask.value(answer, a.get("host"), a.get("user"), ENUM_FIELDS)
    out = json.dumps(answer, ensure_ascii=False)
    ex = {"messages": [{"role": "system", "content": system}, {"role": "user", "content": user},
                       {"role": "assistant", "content": out}]}
    if with_meta:
        ex["meta"] = {"rule_id": a.get("rule_id"), "label": a["status"], "severity": a.get("severity")}
        if relabelled:
            ex["meta"]["relabelled"] = True
    return ex


def export(db_path: str, out_path: str | None, days: float = 0, labels=None, mask: bool = True,
           with_meta: bool = True, exclude=(), exclude_disputed_fp: bool = False) -> dict:
    """내보내고 집계를 돌려준다. out_path 가 None 이면 세기만 한다.
    exclude_disputed_fp: AI 는 공격이라고 답했는데 담당자가 오탐으로 처리한 경보를 (고쳐 쓰지 않고) 뺀다."""
    labels = set(labels or LABELS)
    bad = labels - set(LABELS)
    if bad:
        raise ValueError(f"쓸 수 없는 처리 상태: {sorted(bad)} (가능: {sorted(LABELS)})")
    # 과거 경보의 '최근 24시간 맥락'은 지금 시점과 다르므로 넣지 않는다 (같은 경보는 항상 같은 입력이 되도록)
    an = Analyzer({"llm": {"enabled": False, "use_context": False}}, None)
    masker = Masker() if mask else None
    stats = {"written": 0, "relabelled": 0, "by_label": {}, "by_rule": {}, "skipped": {}, "out": out_path}
    since = time.time() - days * 86400 if days else 0.0
    db = open_db(db_path)
    f = None
    try:
        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
            f = open(out_path, "w", encoding="utf-8", newline="\n")
        for a in iter_alerts(db, since):
            why = skip_reason(a, labels, set(exclude), exclude_disputed_fp)
            if why:
                stats["skipped"][why] = stats["skipped"].get(why, 0) + 1
                continue
            ex = build_example(an, a, masker, with_meta)
            if f:
                f.write(json.dumps(ex, ensure_ascii=False) + "\n")
            stats["written"] += 1
            stats["relabelled"] += int(LABELS[a["status"]] and not ai_agreed_fp(a["llm_result"]))
            stats["by_label"][a["status"]] = stats["by_label"].get(a["status"], 0) + 1
            rid = a.get("rule_id") or "?"
            stats["by_rule"][rid] = stats["by_rule"].get(rid, 0) + 1
    finally:
        if f:
            f.close()
        db.close()
    return stats


def default_db(config: str) -> str:
    db = "data/sels.db"
    if os.path.exists(config):
        import yaml
        with open(config, encoding="utf-8") as fh:
            db = (yaml.safe_load(fh) or {}).get("database", db)
    return db if os.path.isabs(db) else os.path.join(BASE, db)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SelS 학습 자료(JSONL) 내보내기")
    ap.add_argument("--config", default=os.path.join(BASE, "config.yaml"))
    ap.add_argument("--db", help="DB 파일 (기본: 설정 파일의 database)")
    ap.add_argument("--out", default=os.path.join(BASE, "data", "training", "sels_train.jsonl"))
    ap.add_argument("--days", type=float, default=0, help="최근 며칠치만 (기본: 전체)")
    ap.add_argument("--labels", default=",".join(LABELS), help="쓸 처리 상태 (기본: false_positive,ack,closed)")
    ap.add_argument("--exclude-ids", default="", help="뺄 경보 번호 (쉼표로 구분)")
    ap.add_argument("--no-mask", action="store_true", help="IP·호스트·계정을 가리지 않는다")
    ap.add_argument("--no-meta", action="store_true", help="messages 만 쓴다 (meta 키를 받지 않는 학습 도구용)")
    ap.add_argument("--exclude-disputed-fp", action="store_true",
                    help="AI 는 공격이라고 답했는데 담당자가 오탐으로 처리한 경보를 뺀다 (기본: 정답을 오탐에 맞게 고쳐서 넣는다)")
    ap.add_argument("--stats", action="store_true", help="파일을 만들지 않고 건수만 본다")
    args = ap.parse_args(argv)
    db = args.db or default_db(args.config)
    if not os.path.exists(db):
        print(f"DB 파일이 없습니다: {db}", file=sys.stderr)
        return 1
    try:
        exclude = {int(x) for x in args.exclude_ids.split(",") if x.strip()}
        st = export(db, None if args.stats else args.out, args.days,
                    [x.strip() for x in args.labels.split(",") if x.strip()],
                    not args.no_mask, not args.no_meta, exclude, args.exclude_disputed_fp)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(f"학습 예시 {st['written']}건" + ("" if args.stats else f" → {args.out}"))
    names = {"false_positive": "오탐 처리", "ack": "확인함", "closed": "종결"}
    for k, v in sorted(st["by_label"].items()):
        print(f"  {names.get(k, k)}: {v}건")
    if st.get("relabelled"):
        print(f"  오탐 처리 가운데 {st['relabelled']}건은 AI 가 공격이라고 답했던 것이라 정답 문장을 오탐에 맞게 고쳤습니다 "
              "(빼려면 --exclude-disputed-fp).")
    if st["by_rule"]:
        top = sorted(st["by_rule"].items(), key=lambda kv: -kv[1])
        print("  규칙별: " + ", ".join(f"{k} {v}" for k, v in top[:8]) + (" …" if len(top) > 8 else ""))
        if top[0][1] > st["written"] * 0.6 and len(top) > 1:
            print(f"  ! 한 규칙({top[0][0]})이 절반을 넘습니다. 한쪽으로 치우친 자료로 학습하면 다른 경보의 답이 나빠질 수 있습니다.")
    for k, v in sorted(st["skipped"].items(), key=lambda kv: -kv[1]):
        print(f"  제외 {v}건: {k}")
    if st["written"] and not args.stats:
        print("  " + ("IP·호스트·계정을 가렸습니다. " if not args.no_mask else "가리지 않았습니다. ")
              + "URL·명령줄 등 나머지 로그 내용은 그대로이니 밖으로 내보내기 전에 파일을 확인하세요.")
    if not st["written"]:
        print("  내보낼 경보가 없습니다. 대시보드에서 AI 분석이 끝난 경보를 '확인함/종결/오탐'으로 처리하면 쌓입니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
