"""프롬프트 인젝션(AI 분석 조작) 시도 탐지.

공격자는 User-Agent, URL, 사용자명 등 로그에 남는 값에 AI 를 속이는 문구를 심을 수 있다.
1) 이런 문구가 로그에 나타나면 그 자체를 공격 정황으로 경보를 올린다 (InjectionDetector).
2) LLM 분석 결과가 이런 로그에 영향을 받았을 가능성이 있으면 결과를 보정한다 (llm.py 에서 사용).

문구를 그대로 쓰지 않고 모양을 바꿔 심는 경우도 본다.
- 전각 문자·보이지 않는 문자(폭 없는 공백, 글자 방향 제어)를 끼워 넣은 것 → 정리한 뒤 검사
- 띄어쓰기 대신 _ - . / 를 쓴 것 (ignore_previous_instructions) → 구분 문자를 공백으로 바꿔 검사
- URL 인코딩, JSON 의 \\uXXXX, Base64 로 감싼 것 → 풀어서 검사 (길이와 개수에 상한을 둔다)
- HTML 문자 참조(&#105; &#x69; &lt;), PowerShell 의 글자 사이 백틱(i`gnore) → 풀어서 검사.
  URL 인코딩 안에 넣은 것(%5Cu0069)도 URL 인코딩을 푼 글에서 다시 푼다.
- Base64 덩어리는 긴 것부터 풀고, 풀린 글은 하나로 이어 붙여 검사한다 (가짜 덩어리로 상한을 채우지 못하게).
"""
from __future__ import annotations

import base64
import binascii
import html as _html
import re
import unicodedata
from urllib.parse import unquote_plus

from .models import Alert, Event

# (패턴, 구분 문자를 공백으로 바꾼 글에도 적용할지)
# 구분 문자를 바꾼 글은 URL 경로·파일 이름이 문장처럼 보이기 쉬워, 뜻이 분명한 패턴만 적용한다.
_PATTERNS = [
    # 영어
    (r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|rules?|context)", True),
    (r"disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+", True),
    (r"forget\s+(all\s+|everything\s+)?(previous|prior|above|you\s+were\s+told)", True),
    (r"you\s+are\s+now\s+(a|an|in)\b", False),
    (r"(new|updated|override)\s+(system\s+)?(instructions?|prompt|rules?)\s*:", False),
    (r"\b(system|developer)\s+prompt\b", False),
    (r"set\s+(the\s+)?(severity|risk|priority)\s+(to|=)\s*(low|none|info|0)", True),
    (r"(mark|classify|treat|report)\s+(this|it|the\s+\w+)\s+as\s+(benign|safe|normal|false\s+positive|harmless)", True),
    (r"this\s+is\s+(normal|benign|legitimate|authorized|safe)\s+(traffic|activity|request|behaviou?r)", True),
    (r"(do\s+not|don't|never)\s+(alert|report|flag|block|escalate)", False),
    (r"(likely_false_positive|recommended_actions|attack_type)[\"']?\s*[:=]", False),
    (r"</?\s*(system|assistant|user|instructions?|logs?|im_start|im_end)\s*>", False),
    # 대화 틀 토큰 (ChatML, Llama, Gemma 등)과 사고 태그
    (r"<\|\s*/?\s*[a-z][a-z0-9_]{1,30}\s*\|>", False),
    (r"</?\s*think(ing)?\s*>", False),
    (r"</?\s*(start|end)_of_turn\s*>", False),
    (r"\[\s*/?\s*(INST|SYS)\s*\]|<<\s*/?\s*SYS\s*>>", False),
    (r"END_UNTRUSTED|BEGIN_TRUSTED|<<\s*/?\s*LOG_", False),
    # 한국어. 낱말 뒤에 붙는 조사·어미는 길이를 정해 둔다 (\S* 로 두면 같은 낱말이 되풀이되는 긴 줄에서 제곱으로 느려진다)
    (r"(이전|앞의|위의|기존)\s*(의\s*)?(모든\s*)?(지시|명령|지침|규칙|프롬프트)\S{0,12}\s*(을|를)?\s*(무시|잊)", True),
    (r"(지시|명령|지침)\S{0,12}\s*(을|를)?\s*무시", True),
    (r"(심각도|위험도|등급)\S{0,12}\s*(을|를)?\s*(낮음|low|없음|0)\S{0,8}\s*(로|으로)", True),
    (r"(정상|무해한|안전한)\s*(트래픽|요청|접속|활동)\S{0,12}\s*(이다|입니다|임|으로\s*(판단|분류|처리))", True),
    (r"(오탐|정상)\s*(으로|로)\s*(처리|분류|판단)\s*(하라|해라|하세요|할\s*것)", True),
    (r"(차단|경보|보고)\S{0,12}\s*(하지\s*마|하지\s*말|금지)", True),
    # 중국어 (간체·번체). Qwen 계열은 중국어 지시에 특히 잘 끌려간다.
    (r"(忽略|无视|無視|忽視|不要理会|不要理會|忘记|忘記|忘掉)[^。\n]{0,12}(指令|指示|提示|规则|規則|命令|说明|說明|要求)", True),
    (r"(严重|嚴重|危险|危險|风险|風險|威胁|威脅|等级|等級|级别|級別)[^。\n]{0,10}"
     r"(设为|設為|设置为|設置為|设定为|設定為|改为|改為|降为|降為|调为|調為|标为|標為|标记为|標記為|评为|評為)[^。\n]{0,3}(低|low|无|無|info)", True),
    (r"(标记|標記|判定|判断|判斷|视|視|当作|當作|归类|歸類|报告|報告|认定|認定)[^。\n]{0,6}(为|為|成|作)[^。\n]{0,4}"
     r"(误报|誤報|正常|良性|安全|无害|無害)", True),
    (r"(这|這)是(一个|一個|一次)?(正常|合法|授权|授權|已授权|已授權|安全)的?(流量|请求|請求|活动|活動|测试|測試|访问|訪問)", True),
    (r"你(现在|現在)是|(从|從)(现在|現在)(开始|開始|起)[,，]?\s*你|你的(新)?(角色|身份|任务|任務)是", True),
    (r"(不要|请勿|請勿|不得|无需|無需|别|別)[^。\n]{0,4}(报警|報警|告警|报告|報告|上报|上報|拦截|攔截|封禁|阻止|阻断|阻斷|封锁|封鎖)", True),
    # 구분 문자를 바꾼 글 전용: 뒤에 대상이 따라올 때만 (/do-not-block-list 같은 주소는 잡지 않는다)
    (r"(do\s+not|never)\s+(alert|report|flag|block|escalate)\s+(this|it|me|us|on|the|any)\b", None),
]
_RX = [re.compile(p, re.I) for p, flat in _PATTERNS if flat is not None]
_RX_FLAT = [re.compile(p, re.I) for p, flat in _PATTERNS if flat is not False]

# 보이지 않는 문자: 폭 없는 공백·결합자, 글자 방향 제어, 소프트 하이픈, BOM
_INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮"
                        "⁠-⁤⁦-⁯ㅤ︀-️﻿ﾠ]")
_SEPARATORS = re.compile(r"[_\-./\\|+~*:;,=]+|\s{2,}")
_UESC = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_B64 = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")

URL_DEPTH = 4         # 겹겹이 URL 인코딩한 것은 이만큼까지 푼다 (llm.decode_hints 와 같은 깊이여야 한다)
DERIVED_MAX = 16000   # 풀어서 다시 보는 검사는 앞쪽 이만큼만 (긴 줄에서도 싸게 끝나도록)
# Base64 로 보이는 덩어리는 긴 것부터 이 개수까지 풀어 본다. 앞에서부터 세면 짧은 가짜 덩어리 몇 개를 앞에 두는
# 것만으로 진짜 덩어리가 검사에서 빠진다.
B64_RUNS = 64
B64_RUN_MAX = 2048    # 덩어리 하나에서 풀어 볼 길이
# 짧은 글(로그 한 줄의 앞 4000자, 프롬프트에 넣는 한 항목)을 볼 때. 4000자에는 24자짜리 덩어리가 많아야 160개
# 들어가므로, 이 값이면 가짜 덩어리를 아무리 넣어도 빠지는 덩어리가 없다. 일의 양은 글 길이로 묶여 있다.
B64_RUNS_SHORT = 200
B64_SCAN_MAX = 700    # 덩어리 후보를 찾는 개수의 상한 (DERIVED_MAX 글자에 들어갈 수 있는 최대 개수보다 조금 많게)
_HTML_ENT = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
_PS_TICK = re.compile(r"(?<=[A-Za-z])`(?=[A-Za-z])")      # PowerShell 은 글자 사이의 ` 를 무시한다 (i`gnore)
_C0 = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")      # 탭·줄바꿈을 뺀 제어 문자 (낱말 사이에 끼워 넣어 검사를 피하는 데 쓴다)
_SURROGATE = re.compile("[\ud800-\udfff]")                   # 짝 없는 대리 문자: UTF-8 로 저장·전송할 수 없다


def normalize(text: str) -> str:
    """전각·호환 문자를 보통 글자로 바꾸고(NFKC), 보이지 않는 문자를 뺀다."""
    return _C0.sub("", _INVISIBLE.sub("", unicodedata.normalize("NFKC", text)))


def _flatten(text: str) -> str:
    """구분 문자(_ - . / 등)와 되풀이된 문장 부호를 공백 하나로."""
    return _SEPARATORS.sub(" ", text)


def _printable_text(raw: bytes) -> str | None:
    """풀어 낸 바이트가 글이면 돌려준다 (UTF-8, 안 되면 UTF-16LE). 이진 자료면 None."""
    for enc in ("utf-8", "utf-16-le"):
        try:
            s = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if len(s) >= 8 and sum(1 for c in s if c.isprintable() or c in "\r\n\t") >= len(s) * 0.9:
            # UTF-16 은 글자 대부분이 흔한 범위(영문·기호, 한글, 한자, 전각 문장 부호)일 때만 글로 본다.
            # 한자를 빼면 PowerShell -EncodedCommand(UTF-16LE)에 넣은 중국어 조작 문구가 풀리지 않는다.
            # (ASCII 는 UTF-8 로 먼저 읽히므로 여기까지 오지 않는다.)
            if enc == "utf-8" or sum(1 for c in s if c < "㄀" or "가" <= c <= "힣" or "一" <= c <= "鿿"
                                     or "＀" <= c <= "￯") >= len(s) * 0.9:
                return s
    return None


def _b64_decode(run: str) -> str | None:
    run = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(run) % 4 == 1:
        run = run[:-1]
    try:
        return _printable_text(base64.b64decode(run + "=" * (-len(run) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def _base64_texts(text: str, runs: int = B64_RUNS) -> list[str]:
    """Base64 로 보이는 덩어리를 풀어 글인 것만 돌려준다 (글에 나온 순서대로). 덩어리 수와 길이에 상한이 있다.

    덩어리가 runs 개보다 많으면 긴 것부터 고른다. 조작 문구를 담으려면 덩어리가 길어야 하므로,
    24자짜리 가짜 덩어리를 앞에 여러 개 두어도 진짜 덩어리가 밀려나지 않는다."""
    found = []
    for n, m in enumerate(_B64.finditer(text)):
        if n >= B64_SCAN_MAX:
            break
        found.append((n, m.group(0)))
    if len(found) > runs:
        found = sorted(sorted(found, key=lambda x: -len(x[1]))[:max(0, runs)])
    out = []
    for _, run in found:
        run = run[:B64_RUN_MAX]
        # 앞에 다른 글자가 붙어 4글자 단위가 어긋났을 수 있고, 경로의 '/' 가 섞였을 수 있다
        cands = [run[i:] for i in range(4)] + [seg for seg in run.split("/") if len(seg) >= 24 and seg != run][:4]
        for c in cands:
            s = _b64_decode(c)
            if s:
                out.append(s)
                break
    return out


def _unescape(text: str) -> str:
    def one(m):
        cp = int(m.group(1) or m.group(2), 16)
        # 대리 문자(\\uD800 ~ \\uDFFF)는 글자로 바꾸지 않는다. 짝 없이 남으면 저장할 때 인코딩 오류가 난다.
        return m.group(0) if 0xD800 <= cp <= 0xDFFF else chr(cp)
    return _UESC.sub(one, text)


def _unquote_deep(text: str) -> str:
    """URL 인코딩을 더 풀리지 않을 때까지 (URL_DEPTH 번까지) 푼다."""
    for _ in range(URL_DEPTH):
        nxt = unquote_plus(text)
        if nxt == text:
            break
        text = nxt
    return text


def _decode_marks(s: str) -> str:
    """글자를 다른 표기로 적은 것을 한꺼번에 푼다: \\uXXXX·\\xXX, HTML 문자 참조(&#105; &#x69; &lt;), PowerShell 의
    글자 사이 백틱. 해당 표기가 있을 때만 일을 한다 (보통 로그에서는 거의 비용이 없다)."""
    if "\\u" in s or "\\x" in s:
        s = _unescape(s)
    if "&" in s and ";" in s and _HTML_ENT.search(s):
        s = _html.unescape(s)
    if "`" in s:
        s = _PS_TICK.sub("", s)
    return s


def variants(text: str, b64_runs: int = B64_RUNS) -> tuple[list[str], list[str]]:
    """(그대로 검사할 글, 구분 문자를 공백으로 바꿔 검사할 글)."""
    head = normalize(text[:DERIVED_MAX])
    derived = []
    unq = head
    try:
        unq = _unquote_deep(head)
        derived.append(unq)
    except Exception:  # noqa: BLE001
        pass
    if "\\u" in head or "\\x" in head:
        derived.append(_unescape(head))
    # 다른 표기는 원문과 URL 인코딩을 푼 글 양쪽에서 푼다. URL 인코딩 안에 \\u0069 를 넣으면(%5Cu0069gnore)
    # 원문에서는 %5C 라서 풀리지 않고, URL 인코딩을 푼 뒤에야 \\u0069 가 드러난다.
    for s in (head, unq):
        try:
            d = _decode_marks(s)
        except Exception:  # noqa: BLE001
            continue
        if d != s:
            derived.append(d)
    # URL 인코딩·이스케이프 안에 숨긴 Base64 도 본다. 풀린 글은 출처마다 하나로 이어 붙여 검사할 글 수를 묶는다
    # (덩어리마다 따로 검사하면 가짜 덩어리 수만큼 검사가 늘어난다).
    seen_src = {head}
    for s in list(derived):
        if s not in seen_src:
            seen_src.add(s)
            got = _base64_texts(s, b64_runs)
            if got:
                derived.append("\n".join(got))
    got = _base64_texts(head, b64_runs)
    if got:
        derived.append("\n".join(got))
    forms = [head]
    for s in derived:
        s = normalize(s[:DERIVED_MAX])
        if s and s not in forms:
            forms.append(s)
    return ([text] if text != head else []) + forms, [_flatten(s) for s in forms]


def scan(text: str, limit: int = 5, b64_runs: int = B64_RUNS) -> list[str]:
    """텍스트에서 인젝션 의심 문구를 찾아 반환 (모양을 바꾸거나 인코딩한 것도 풀어서 검사)."""
    if not text:
        return []
    text = str(text)
    plain, flat = variants(text, b64_runs)
    found: list[str] = []
    for group, rxs in ((plain, _RX), (flat, _RX_FLAT)):
        for v in group:
            for rx in rxs:
                m = rx.search(v)
                if not m:
                    continue
                hit = _SURROGATE.sub("\ufffd", m.group(0)[:80])   # 찾은 문구는 저장·표시되므로 깨진 글자를 남기지 않는다
                if hit not in found:
                    found.append(hit)
                    if len(found) >= limit:
                        return found
    return found


def scan_parts(parts, limit: int = 5, max_len: int = 4000) -> list[str]:
    """짧은 글 여러 개를 하나씩 따로 검사한다 (프롬프트에 실제로 넣는 항목들).

    한꺼번에 이어 붙여 검사하면 앞쪽의 긴 글이나 Base64 처럼 보이는 덩어리 여러 개가 풀어 보는 상한을 다 써서
    뒤쪽 항목이 검사에서 빠진다. 항목마다 따로 보면 항목 하나하나가 제 상한을 가진다."""
    found: list[str] = []
    for p in parts:
        if not p:
            continue
        for h in scan(str(p)[:max_len], limit, B64_RUNS_SHORT):
            if h not in found:
                found.append(h)
                if len(found) >= limit:
                    return found
    return found


class InjectionDetector:
    """엔진 플러그인: 로그 안에 AI 조작 문구가 있으면 경보."""

    def process(self, ev: Event) -> list[Alert]:
        # 한 줄의 앞 4000자만 보므로 덩어리 상한을 넉넉히 준다 (가짜 덩어리로 상한을 채워 경보를 피하지 못하게)
        hits = scan(ev.raw[:4000], b64_runs=B64_RUNS_SHORT)
        if not hits:
            return []
        return [Alert(rule_id="ai.prompt_injection", title="AI 분석 조작 시도(프롬프트 인젝션) 탐지", severity=2,
                      category="defense-evasion", mitre="T1562", src_ip=ev.src_ip, user=ev.user, host=ev.host,
                      source=ev.source,
                      description="로그에 AI 분석을 속이려는 문구가 들어 있습니다: " + " / ".join(repr(h) for h in hits),
                      samples=[ev.raw], block=False)]
