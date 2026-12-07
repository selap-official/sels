"""공통 데이터 모델."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

SEV_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}
SEV_KO = {1: "낮음", 2: "보통", 3: "높음", 4: "심각"}
SEV_FROM_NAME = {v: k for k, v in SEV_NAMES.items()}


def sev_value(v, default: int = 2) -> int:
    # bool 은 int 의 하위 형이라 True 가 1(낮음)로 통과한다. 등급으로 받지 않는다.
    if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 4:
        return v
    if isinstance(v, str):
        return SEV_FROM_NAME.get(v.strip().lower(), default)
    return default


@dataclass
class Event:
    """정규화된 로그 이벤트."""
    source: str          # web | auth | firewall | suricata | winevent
    host: str
    message: str
    raw: str
    src_ip: str | None = None
    user: str | None = None
    fields: dict = field(default_factory=dict)
    # 이벤트가 일어난 시각. 파서가 로그 줄에 적힌 시각으로 바꿔 넣는다(parsers._stamp).
    # 줄에 시각이 없거나 믿기 어려우면(너무 미래·너무 과거) 받은 시각 그대로다.
    ts: float = field(default_factory=time.time)


@dataclass
class Alert:
    """탐지 엔진이 만든 보안 경보."""
    rule_id: str
    title: str
    severity: int        # 1 낮음 ~ 4 심각
    category: str
    mitre: str
    src_ip: str | None
    user: str | None
    host: str
    source: str
    description: str = ""
    samples: list = field(default_factory=list)
    block: bool = False  # IPS 자동 차단 대상 여부
    count: int = 1
    ts: float = field(default_factory=time.time)
