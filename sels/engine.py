"""파이프라인: 파싱 -> 탐지 -> 중복 억제 -> 저장 -> LLM 분석 큐 / IPS."""
from __future__ import annotations

import logging
import threading
import time
from collections import Counter

from .eventlog import scrub, scrub_text
from .models import SEV_KO, Event
from .parsers import classify_syslog, make_parser
from .rules import Detector

log = logging.getLogger("sels.engine")


class Engine:
    def __init__(self, cfg: dict, storage, analyzer, responder, notifier=None):
        self.detector = Detector(cfg)
        self.storage, self.analyzer, self.responder = storage, analyzer, responder
        self.notifier = notifier
        self.suppress = float((cfg.get("detection") or {}).get("suppress_seconds", 300))
        self.recent: dict = {}
        self.lock = threading.Lock()
        self.stats: Counter = Counter()
        self.total = 0
        self._auto = {k: make_parser(k) for k in ("auth", "firewall", "suricata")}
        # 추가 탐지기 플러그인: process(ev) -> list[Alert] 를 가진 객체 (Sigma, 이상행위, 위협정보 등)
        self.extra_detectors: list = []
        # 경보 생성 후 호출되는 훅: fn(alert, alert_id)  (사건 묶기 등)
        self.alert_hooks: list = []
        # 이벤트마다(탐지 전에) 호출되는 훅: fn(ev). 엔진 잠금 안에서 불리므로 가볍게 끝나야 한다
        # (사건 묶기가 '어느 주소에서 어느 계정으로 로그인했는지'를 기억하는 데 쓴다)
        self.event_hooks: list = []
        # 1시간마다 불리는 정리 작업: fn()  (감사 로그 보관 기간 등)
        self.purge_hooks: list = []
        # 원본 로그 저장소 (eventlog.EventLog). 사고 조사 때 검색용
        self.eventlog = None

    def add_detector(self, det):
        self.extra_detectors.append(det)

    def raise_alert(self, a):
        """수집 파이프라인 밖(파일 무결성 감시, 보안 설정 점검 등)에서 직접 경보를 올릴 때 사용."""
        with self.lock:
            return self._emit(a)

    def start(self):
        threading.Thread(target=self._flush_loop, name="stats-flush", daemon=True).start()

    def ingest(self, parser, line: str, host: str | None = None):
        line = line.rstrip("\r\n")
        if not line.strip():
            return
        try:
            ev = parser(line, host)
        except Exception as e:  # noqa: BLE001  파서 오류로 수집이 멈추면 안 된다
            log.debug("파싱 오류: %s / %r", e, line[:200])
            return
        if ev is not None:
            self.ingest_event(ev)
        # 여러 줄을 모아 사건 하나를 만드는 파서(auditd)는 한 줄에 여러 사건이 끝날 수 있다. 남은 것을 마저 받는다.
        pop = getattr(parser, "pop_ready", None)
        if pop is not None:
            for _ in range(1024):
                try:
                    more = pop()
                except Exception as e:  # noqa: BLE001
                    log.debug("파서 대기열 오류: %s", e)
                    break
                if more is None:
                    break
                self.ingest_event(more)

    def ingest_auto(self, line: str, host: str | None = None):
        self.ingest(self._auto[classify_syslog(line)], line, host)

    def ingest_event(self, ev: Event):
        if self.eventlog is not None:
            self.eventlog.add(ev)
        with self.lock:
            self.total += 1
            # 분당 수집량 통계는 '받은 시각' 기준이다 (수집이 살아 있는지 보는 용도).
            # 탐지의 시간 창은 각 탐지기가 이벤트 시각(ev.ts, 로그에 적힌 시각)으로 센다.
            self.stats[(int(time.time() // 60), ev.source)] += 1
            for hook in self.event_hooks:
                try:
                    hook(ev)
                except Exception as e:  # noqa: BLE001
                    log.exception("이벤트 훅 오류: %s", e)
            alerts = []
            for det in [self.detector, *self.extra_detectors]:
                try:
                    alerts += det.process(ev) or []
                except Exception as e:  # noqa: BLE001  탐지기 하나의 오류가 전체를 멈추면 안 된다
                    log.exception("탐지 오류(%s): %s", type(det).__name__, e)
            for a in alerts:
                try:
                    self._emit(a)
                except Exception as e:  # noqa: BLE001  경보 하나의 저장 실패가 같은 이벤트의 나머지 경보를 막으면 안 된다
                    log.exception("경보 저장 오류(%s): %s", getattr(a, "rule_id", "?"), e)

    rule_filter = None  # fn(alert) -> True 면 경보를 만들지 않는다 (익히는 기간에 관리자가 승인한 숨김)

    def _emit(self, a):
        if self.rule_filter is not None:
            try:
                if self.rule_filter(a):
                    return None
            except Exception as e:  # noqa: BLE001  숨김 판단이 실패하면 경보를 낸다
                log.warning("경보 숨김 판단 오류: %s", e)
        self._scrub_alert(a)
        subject = a.src_ip or a.user
        key = (a.rule_id, subject or a.host, "" if subject else (a.description or "")[:160])
        prev = self.recent.get(key)
        if prev and a.ts - prev[1] < self.suppress:
            self.storage.bump_alert(prev[0], a)
            self.recent[key] = (prev[0], a.ts)
            return prev[0]
        alert_id = self.storage.insert_alert(a)
        self.recent[key] = (alert_id, a.ts)
        if len(self.recent) > 20000:
            cut = a.ts - self.suppress
            self.recent = {k: v for k, v in self.recent.items() if v[1] >= cut}
        log.info("경보 #%s [%s] %s src=%s", alert_id, SEV_KO[a.severity], a.title, a.src_ip)
        self.responder.on_alert(a, alert_id)
        # 훅(사건 묶기 등)을 분석 요청보다 먼저 부른다. 분석기는 다른 스레드에서 곧바로 경보를 읽는데,
        # 새 사건의 첫 경보가 사건에 붙기 전에 읽히면 사건 정보 없이 분석된다.
        for hook in self.alert_hooks:
            try:
                hook(a, alert_id)
            except Exception as e:  # noqa: BLE001
                log.exception("경보 훅 오류: %s", e)
        self.analyzer.submit(alert_id, a.severity)
        if self.notifier is not None:
            self.notifier.on_alert(alert_id, a.severity)
        return alert_id

    _ALERT_TEXT = ("rule_id", "title", "category", "mitre", "src_ip", "user", "host", "source", "description")

    @classmethod
    def _scrub_alert(cls, a):
        """경보의 글자 필드에서 저장할 수 없는 글자(짝 없는 서로게이트)를 바꾼다 (eventlog.scrub_text).

        그대로 두면 storage.insert_alert 가 UnicodeEncodeError 로 실패해 그 경보가 사라진다.
        """
        for k in cls._ALERT_TEXT:
            v = getattr(a, k, None)
            if isinstance(v, str) and not v.isascii():
                c = scrub_text(v)
                if c is not v:
                    setattr(a, k, c)
        smp = getattr(a, "samples", None)
        if smp:
            for x in smp:
                if not (isinstance(x, str) and x.isascii()):
                    clean = scrub(list(smp))
                    if clean != smp:
                        a.samples = clean
                    break

    def _flush_loop(self):
        n = 0
        while True:
            time.sleep(10)
            with self.lock:
                counts, self.stats = self.stats, Counter()
            try:
                self.storage.flush_stats(counts)
                n += 1
                if n % 360 == 0:  # 1시간마다 오래된 데이터 정리
                    self.storage.purge(self.keep_days)
                    for hook in self.purge_hooks:
                        try:
                            hook()
                        except Exception as e:  # noqa: BLE001
                            log.warning("정리 작업 오류: %s", e)
            except Exception as e:  # noqa: BLE001
                log.warning("통계 저장 실패: %s", e)

    keep_days = 90
