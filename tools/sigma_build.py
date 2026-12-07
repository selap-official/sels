"""SelS 자체 Sigma 규칙 빌드 + 검증 도구.

rules/catalog/<분야>/*.yml (사람이 쓰는 원본 카탈로그) 를 읽어
rules/sigma/sels/<분야>/<key>.yml (표준 Sigma 형식) 을 만들고, 모든 규칙을 자동 검증한다.

검증 항목
  1. 형식: key 유일/형식, 제목·설명·등급·ATT&CK 태그, logsource 지원 여부, 탐지 조건 컴파일
  2. 양성 시험: tests.match 의 이벤트를 실제 파서로 만들어 넣었을 때 해당 규칙이 반드시 탐지
  3. 음성 시험: tests.nomatch 의 이벤트에서는 탐지되면 안 됨
  4. 정상 로그 시험: tests/data/benign/*.yml 의 정상 이벤트 전체에서 이 규칙이 탐지되면 오탐으로 실패
  5. 성능: 전체 규칙을 올린 상태에서 이벤트당 평균 처리 시간

사용: python tools/sigma_build.py [--check] [--area windows-lolbin] [--report out.json] [--perf]
  --check  : 파일을 쓰지 않고 검증만 (생성물과 카탈로그가 다르면 실패)

카탈로그 형식 (rules/catalog/README.md 참고)
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sels.parsers import WebParser, parse_firewall, parse_suricata, parse_syslog, parse_winevent  # noqa: E402
from sels.sigma import SigmaEngine, event_logsource, logsource_supported  # noqa: E402

CATALOG = os.path.join(ROOT, "rules", "catalog")
OUT = os.path.join(ROOT, "rules", "sigma", "sels")
BENIGN = os.path.join(ROOT, "tests", "data", "benign")
NS = uuid.UUID("6f1d8a52-3c1e-4a8e-9a57-10ca150c0000")  # SelS 규칙 id 네임스페이스 (key -> 고정 UUID)
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,79}$")
LEVELS = {"informational", "low", "medium", "high", "critical"}
TAG_RE = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z_-]+)$|^(cve\.\d{4}-\d+|sels\.[a-z0-9_.-]+|car\.[0-9a-z-]+)$")
CHANNELS = {
    "sysmon": "Microsoft-Windows-Sysmon/Operational", "security": "Security", "system": "System",
    "application": "Application", "powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell-classic": "Windows PowerShell", "defender": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational", "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "bits": "Microsoft-Windows-Bits-Client/Operational", "dns-client": "Microsoft-Windows-DNS-Client/Operational",
}
RULE_FIELDS = ("key", "title", "description", "level", "tags", "detection", "tests")
TEST_KINDS = ("match", "nomatch", "match_sequence", "nomatch_sequence")
OPTIONAL = ("logsource", "falsepositives", "references", "status", "fields", "related")
_web = WebParser()


# ---------------------------------------------------------------------------- 시험 이벤트 -> 실제 파서
def make_event(spec):
    """시험 이벤트 명세를 실제 SelS 파서로 Event 로 만든다.

    {win: {EventID: 1, Channel: sysmon, Data: {...}}}   Windows 이벤트 (Channel 은 약칭 가능)
    {syslog: "Dec  2 10:00:00 host sshd[1]: ..."}        리눅스 syslog / auth.log 한 줄
    {web: '1.2.3.4 - - [..] "GET / HTTP/1.1" 200 1 "-" "UA"'}  웹 접근 로그 한 줄
    {fw: "..."}                                           방화벽 로그 한 줄 (UFW/iptables/pfirewall)
    {suricata: {...}}                                     Suricata eve.json 레코드
    {audit: "..."}                                        auditd 로그 한 줄 (파서가 지원할 때)
    """
    if not isinstance(spec, dict) or len(spec) != 1:
        raise ValueError(f"시험 이벤트는 키 하나짜리 dict 여야 합니다: {spec!r}")
    kind, v = next(iter(spec.items()))
    if kind == "win":
        ch = str(v.get("Channel", "security"))
        rec = {"Channel": CHANNELS.get(ch.lower(), ch), "Id": int(v.get("EventID", 0)),
               "Provider": v.get("Provider", ""), "Data": dict(v.get("Data") or {}), "Host": "TESTHOST"}
        return parse_winevent(rec)
    if kind == "syslog":
        return parse_syslog(str(v))
    if kind == "web":
        return _web(str(v))
    if kind == "fw":
        return parse_firewall(str(v))
    if kind == "suricata":
        return parse_suricata(v if isinstance(v, str) else json.dumps(v))
    if kind == "audit":
        # 한 줄이면 상태 없는 파서, 여러 줄(같은 serial 의 SYSCALL/EXECVE/PATH/...)이면 실제 수집 경로처럼
        # AuditdParser 에 한 줄씩 넣고 끝에서 flush 한다. 사건이 여러 개면 첫 사건을 쓴다.
        from sels.parsers import AuditdParser, parse_auditd
        lines = [x for x in str(v).split("\n") if x.strip()]  # splitlines 는 0x1d(ENRICHED 구분자)도 자름
        if len(lines) <= 1:
            return parse_auditd(str(v))
        p = AuditdParser()
        evs = [e for e in (p(x) for x in lines) if e is not None] + p.flush()
        return evs[0] if evs else None
    raise ValueError(f"알 수 없는 시험 이벤트 종류: {kind}")


# ---------------------------------------------------------------------------- 카탈로그 -> Sigma
def load_catalog(area: str | None = None):
    items, errors = [], []
    for path in sorted(glob.glob(os.path.join(CATALOG, "**", "*.yml"), recursive=True)):
        rel = os.path.relpath(path, CATALOG).replace("\\", "/")
        top = rel.split("/")[0]
        if area and top != area:
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            errors.append((rel, "", f"YAML 오류: {e}"))
            continue
        defaults = doc.get("defaults") or {}
        for i, r in enumerate(doc.get("rules") or []):
            if not isinstance(r, dict):
                errors.append((rel, f"#{i+1}", "규칙이 dict 가 아님"))
                continue
            merged = {**{k: v for k, v in defaults.items() if k != "tags"}, **r}
            merged["tags"] = list(dict.fromkeys(list(defaults.get("tags") or []) + list(r.get("tags") or [])))
            merged["_area"] = doc.get("area") or top
            merged["_file"] = rel
            items.append(merged)
    return items, errors


def to_sigma(r: dict) -> dict:
    doc = {
        "title": r["title"],
        "id": str(uuid.uuid5(NS, r["key"])),
        "status": r.get("status", "experimental"),
        "description": r["description"],
        "author": "SelS",
        "date": r.get("date", "2026-12-04"),
        "tags": r["tags"],
        "logsource": r["logsource"],
        "detection": r["detection"],
        "falsepositives": r.get("falsepositives") or ["알려진 오탐 없음 (환경에 따라 다를 수 있음)"],
        "level": r["level"],
    }
    for k in ("references", "fields", "related"):
        if r.get(k):
            doc[k] = r[k]
    doc["license"] = "SelS 자체 작성 규칙"
    return doc


def lint(r: dict, seen: dict) -> list[str]:
    errs = []
    for k in RULE_FIELDS + ("logsource",):
        if not r.get(k):
            errs.append(f"필수 항목 없음: {k}")
    for k in r:
        if not k.startswith("_") and k not in RULE_FIELDS + OPTIONAL + ("date",):
            errs.append(f"알 수 없는 항목: {k}")
    key = str(r.get("key", ""))
    if key and not KEY_RE.match(key):
        errs.append(f"key 형식 오류 (소문자/숫자/하이픈 3~80자): {key}")
    if key in seen:
        errs.append(f"key 중복: {key} (이미 {seen[key]})")
    if r.get("level") not in LEVELS:
        errs.append(f"level 오류: {r.get('level')}")
    tags = r.get("tags") or []
    if not any(re.match(r"^attack\.t\d{4}", t) for t in tags):
        errs.append("ATT&CK 기법 태그(attack.tXXXX) 가 하나 이상 필요")
    bad = [t for t in tags if not TAG_RE.match(str(t))]
    if bad:
        errs.append(f"태그 형식 오류: {bad}")
    if r.get("logsource"):
        ok, why = logsource_supported(r["logsource"])
        if not ok:
            errs.append(f"지원하지 않는 logsource: {why}")
    t = r.get("tests") or {}
    for k in t:
        if k not in TEST_KINDS:
            errs.append(f"알 수 없는 시험 항목: tests.{k} (가능: {', '.join(TEST_KINDS)})")
    for k in ("match_sequence", "nomatch_sequence"):
        if t.get(k) is not None and not (isinstance(t[k], list) and all(isinstance(x, list) and x for x in t[k])):
            errs.append(f"tests.{k} 는 이벤트 목록의 목록이어야 함: [[ev, ev, ...], ...]")
    if is_aggregation(r):
        if not t.get("match_sequence"):
            errs.append("집계 규칙은 tests.match_sequence (차례로 넣으면 탐지돼야 하는 이벤트 묶음) 가 하나 이상 필요")
        if not (t.get("nomatch") or t.get("nomatch_sequence")):
            errs.append("집계 규칙은 tests.nomatch 또는 tests.nomatch_sequence 가 하나 이상 필요")
    else:
        if not (t.get("match") or t.get("match_sequence")):
            errs.append("tests.match (탐지돼야 하는 이벤트) 가 하나 이상 필요")
        if not t.get("nomatch"):
            errs.append("tests.nomatch (탐지되면 안 되는 비슷한 정상 이벤트) 가 하나 이상 필요")
    if len(str(r.get("title", ""))) > 120:
        errs.append("제목이 너무 김 (120자 이하)")
    if r.get("title") and not re.search(r"[가-힣]", str(r["title"])):
        errs.append("제목은 한국어로")
    return errs


def is_aggregation(r: dict) -> bool:
    cond = (r.get("detection") or {}).get("condition") if isinstance(r.get("detection"), dict) else None
    return any(isinstance(c, str) and "|" in c for c in (cond if isinstance(cond, list) else [cond]))


BENIGN_DAY = 9 * 3600  # 정상 로그 한 파일을 업무 시간 9시간에 고르게 펼친다 (집계 규칙 시험용)


def load_benign():
    """정상 이벤트 목록 [(이름, Event)]. 집계 규칙이 '한순간에 몰린 이벤트'로 오판하지 않도록
    파일마다 이벤트 시각(ts)을 9시간에 고르게 나눠 준다 (파일 안 순서 = 시간 순서)."""
    events = []
    base = 1796000000.0  # 고정 기준 시각 (결정적)
    for path in sorted(glob.glob(os.path.join(BENIGN, "*.yml"))):
        with open(path, encoding="utf-8") as f:
            specs = yaml.load(f, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or []
        n = max(len(specs), 1)
        for i, spec in enumerate(specs):
            try:
                ev = make_event(spec)
            except ValueError as e:
                raise SystemExit(f"{path} #{i+1}: {e}") from e
            if ev is not None:
                ev.ts = base + BENIGN_DAY * i / n
                events.append((f"{os.path.basename(path)}#{i+1}", ev))
    return events


# ---------------------------------------------------------------------------- 메인
def build(area=None, check=False, perf=False, report=None, quiet=False) -> dict:
    items, cat_errors = load_catalog(area)
    problems: dict[str, list[str]] = {}

    def bad(key, msg):
        problems.setdefault(key, []).append(msg)

    for f, k, m in cat_errors:
        bad(f"{f} {k}", m)
    seen, good = {}, []
    # 전체 key 중복은 다른 분야까지 확인
    all_items = items if area is None else load_catalog(None)[0]
    for r in all_items:
        if area and r["_area"] != area:
            seen.setdefault(str(r.get("key")), r["_file"])
    for r in items:
        errs = lint(r, seen)
        seen[str(r.get("key"))] = r["_file"]
        if errs:
            for e in errs:
                bad(f"{r['_file']}:{r.get('key')}", e)
        else:
            good.append(r)

    # 임시 폴더에 생성해서 실제 SigmaEngine 으로 컴파일/시험
    tmp = tempfile.mkdtemp(prefix="sigma_build_")
    try:
        for r in good:
            d = os.path.join(tmp, r["_area"])
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, r["key"] + ".yml"), "w", encoding="utf-8") as f:
                yaml.safe_dump(to_sigma(r), f, allow_unicode=True, sort_keys=False)
        eng = SigmaEngine([tmp], min_level="informational")
        st = eng.load()
        for fpath, msg in st.get("errors") or []:
            k = os.path.splitext(os.path.basename(fpath))[0]
            bad(k, f"Sigma 컴파일 오류: {msg}")
        for fpath, msg in st.get("unsupported") or []:
            k = os.path.splitext(os.path.basename(fpath))[0]
            bad(k, f"엔진이 지원하지 않음: {msg}")
        rid = {str(uuid.uuid5(NS, r["key"])): r for r in good}
        by_key = {}
        for rule in eng.rules:
            r = rid.get(getattr(rule, "id", ""))
            if r:
                by_key[r["key"]] = rule.rule_id

        rule_obj = {r.rule_id: r for r in eng.rules}

        def hits(ev):
            return {a.rule_id for a in eng.process(ev)}

        def reset_aggs():
            for ro in eng.rules:
                if getattr(ro, "agg", None) is not None:
                    ro.agg.reset()

        def run_sequence(k, label, specs) -> bool | None:
            """이벤트를 차례로 넣고 규칙 k 가 한 번이라도 탐지했는지. 이벤트를 못 만들면 None."""
            evs = []
            for j, spec in enumerate(specs):
                try:
                    ev = make_event(spec)
                except ValueError as e:
                    bad(k, f"{label} 이벤트#{j+1}: {e}")
                    return None
                if ev is None:
                    bad(k, f"{label} 이벤트#{j+1}: 파서가 이 로그를 해석하지 못함 (형식 확인)")
                    return None
                evs.append(ev)
            reset_aggs()
            t0 = time.time()
            fired = False
            for j, ev in enumerate(evs):
                ev.ts = t0 + j * 0.001  # 차례대로, 아주 짧은 간격
                if by_key[k] in hits(ev):
                    fired = True
            reset_aggs()
            return fired

        for r in good:
            k = r["key"]
            if k not in by_key:
                bad(k, "엔진에 로드되지 않음")
                continue
            ro = rule_obj.get(by_key[k])
            agg = getattr(ro, "agg", None) is not None
            tests = r["tests"]
            for i, seq in enumerate(tests.get("match_sequence") or []):
                if run_sequence(k, f"match_sequence#{i+1}", seq) is False:
                    bad(k, f"match_sequence#{i+1}: 차례로 넣었는데 끝까지 탐지 안 됨")
            for i, seq in enumerate(tests.get("nomatch_sequence") or []):
                if run_sequence(k, f"nomatch_sequence#{i+1}", seq):
                    bad(k, f"nomatch_sequence#{i+1}: 정상 묶음인데 탐지됨")
            if agg:
                # 집계 규칙: match/nomatch 는 '집계 전 조건(selection)'에 일치하는지만 본다
                for kind, want in (("match", True), ("nomatch", False)):
                    for i, spec in enumerate(tests.get(kind) or []):
                        try:
                            ev = make_event(spec)
                        except ValueError as e:
                            bad(k, f"{kind}#{i+1}: {e}")
                            continue
                        if ev is None:
                            if want:
                                bad(k, f"{kind}#{i+1}: 파서가 이 로그를 해석하지 못함 (형식 확인)")
                            continue
                        lsok = ro in eng._candidates(event_logsource(ev))  # logsource 도 맞아야 함
                        if (lsok and ro.match_event(ev)) != want:
                            bad(k, f"{kind}#{i+1}: 집계 전 조건이 " + ("일치해야 하는데 안 함" if want else "일치하면 안 되는데 일치함"))
                continue
            for i, spec in enumerate(tests.get("match") or []):
                try:
                    ev = make_event(spec)
                except ValueError as e:
                    bad(k, f"match#{i+1}: {e}")
                    continue
                if ev is None:
                    bad(k, f"match#{i+1}: 파서가 이 로그를 해석하지 못함 (형식 확인)")
                elif by_key[k] not in hits(ev):
                    bad(k, f"match#{i+1}: 탐지돼야 하는데 탐지 안 됨")
            for i, spec in enumerate(tests.get("nomatch") or []):
                try:
                    ev = make_event(spec)
                except ValueError as e:
                    bad(k, f"nomatch#{i+1}: {e}")
                    continue
                if ev is not None and by_key[k] in hits(ev):
                    bad(k, f"nomatch#{i+1}: 정상 이벤트인데 탐지됨")

        benign = load_benign() if os.path.isdir(BENIGN) else []
        reset_aggs()
        fp: dict[str, list[str]] = {}
        inv = {v: k for k, v in by_key.items()}
        for name, ev in benign:
            for h in hits(ev):
                if h in inv:
                    fp.setdefault(inv[h], []).append(name)
        for k, names in fp.items():
            bad(k, f"정상 로그 {len(names)}건에서 오탐: {', '.join(names[:3])}")

        perf_ms = None
        if perf and benign:
            evs = [e for _, e in benign]
            best = None
            for _ in range(3):
                t0 = time.perf_counter()
                for ev in evs:
                    eng.process(ev)
                dt = (time.perf_counter() - t0) / len(evs) * 1000
                best = dt if best is None else min(best, dt)
            perf_ms = round(best, 4)

        ok_keys = [r for r in good if r["key"] not in problems]
        if not check and not area:
            # 전체 빌드: 통과한 규칙만 출력 폴더에 다시 씀
            if os.path.isdir(OUT):
                shutil.rmtree(OUT)
        if not check:
            for r in ok_keys:
                d = os.path.join(OUT, r["_area"])
                if area and r["_area"] == area and os.path.isdir(d) and not getattr(build, "_cleared", False):
                    shutil.rmtree(d)
                    build._cleared = True
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, r["key"] + ".yml"), "w", encoding="utf-8") as f:
                    f.write("# 자동 생성 파일: rules/catalog 를 고친 뒤 python tools/sigma_build.py 로 다시 만드세요\n")
                    yaml.safe_dump(to_sigma(r), f, allow_unicode=True, sort_keys=False)
        build._cleared = False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    by_area: dict[str, int] = {}
    for r in ok_keys:
        by_area[r["_area"]] = by_area.get(r["_area"], 0) + 1
    res = {"total": len(items), "passed": len(ok_keys), "failed": len(problems), "by_area": by_area,
           "benign_events": len(benign), "ms_per_event": perf_ms, "problems": problems}
    if report:
        with open(report, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
    if not quiet:
        for k, msgs in sorted(problems.items()):
            for m in msgs:
                print(f"  ✗ {k}: {m}")
        print(f"규칙 {res['total']}개 중 통과 {res['passed']}개 / 문제 {res['failed']}개 · 분야별 {by_area}"
              f" · 정상 이벤트 {len(benign)}건" + (f" · 이벤트당 {perf_ms}ms" if perf_ms is not None else ""))
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--area")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--perf", action="store_true")
    ap.add_argument("--report")
    a = ap.parse_args()
    res = build(a.area, a.check, a.perf, a.report)
    sys.exit(1 if res["failed"] else 0)


if __name__ == "__main__":
    main()
