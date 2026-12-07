"""SelS 실행: python run.py [--config config.yaml]"""
from __future__ import annotations

import argparse
import logging
import os
import secrets
import shutil
import sys
import time

import yaml

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from sels.agent_api import AgentRegistry  # noqa: E402
from sels.anomaly import AnomalyDetector  # noqa: E402
from sels.auth import AuthStore  # noqa: E402
from sels.fim import FIMMonitor  # noqa: E402
from sels.sca import SCARunner  # noqa: E402
from sels.sigma import SigmaEngine  # noqa: E402
from sels.threatintel import ThreatIntel  # noqa: E402
from sels.collectors import start_collectors  # noqa: E402
from sels.incidents import IncidentTracker  # noqa: E402
from sels.injection import InjectionDetector  # noqa: E402
from sels.engine import Engine  # noqa: E402
from sels.llm import Analyzer  # noqa: E402
from sels.notify import EmailNotifier  # noqa: E402
from sels.responder import Responder  # noqa: E402
from sels.storage import Storage  # noqa: E402
from sels.web import create_app  # noqa: E402
from sels.backup import BackupManager, restore  # noqa: E402
from sels.cloud import CloudCollector, CloudDetector  # noqa: E402
from sels.cloudinfra import CloudInfraDetector  # noqa: E402
from sels.eventlog import EventLog  # noqa: E402
from sels.health import HealthMonitor  # noqa: E402
from sels.setup import Settings, apply_autodetect, apply_overlay  # noqa: E402
from sels import tlscert  # noqa: E402
from sels import assets, canary, integrity, patches  # noqa: E402


def write_secret(path: str, text: str):
    """비밀 값을 소유자만 읽을 수 있는 파일로 쓴다 (리눅스 0600. Windows 는 설치 스크립트가 data 폴더 권한을 제한)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def is_loopback_host(host: str) -> bool:
    import ipaddress
    h = (host or "").strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def load_config(path: str) -> dict:
    if not os.path.exists(path):
        shutil.copy(os.path.join(BASE, "config.example.yaml"), path)
        print(f"[설정] {path} 가 없어 예제 설정으로 만들었습니다. 환경에 맞게 수정하세요.")
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    cfg["_config_path"] = os.path.abspath(path)
    db = cfg.get("database", "data/sels.db")
    cfg["database"] = db if os.path.isabs(db) else os.path.join(BASE, db)
    # 화면(설치 마법사)에서 바꾼 설정과 메일 비밀번호를 덮어 씀
    cfg = apply_overlay(cfg, os.path.dirname(cfg["database"]))
    # 이 PC 에 있는 로그를 찾아 자동으로 수집 (auto_sources: false 로 끔)
    apply_autodetect(cfg)
    srv = cfg.setdefault("server", {})
    srv.setdefault("host", "127.0.0.1")
    srv.setdefault("port", 8787)
    srv.setdefault("username", "admin")
    # YAML 에서 따옴표 없이 숫자만 쓰면 정수가 된다 (password: 12345678) → 문자열로 통일
    srv["password"] = "" if srv.get("password") is None else str(srv["password"])
    if srv["password"] and len(srv["password"]) < 8:
        raise SystemExit("[설정 오류] server.password 는 8자 이상이어야 합니다. 비워 두면 무작위로 만듭니다.")
    if not srv["password"]:
        pw_file = os.path.join(BASE, "data", "admin_password.txt")
        os.makedirs(os.path.dirname(pw_file), exist_ok=True)
        saved = ""
        if os.path.exists(pw_file):
            with open(pw_file, encoding="utf-8") as f:
                saved = f.read().strip()
        if len(saved) >= 12:
            srv["password"] = saved
        else:
            # 파일이 없거나 비어 있으면(잘린 저장, 직접 지움) 빈 비밀번호 관리자가 생기지 않도록 새로 만든다
            srv["password"] = secrets.token_urlsafe(12)
            write_secret(pw_file, srv["password"])
            cfg["_admin_pw_new"] = True
        cfg["_admin_pw_file"] = pw_file
    # 상대 경로는 프로그램 폴더 기준
    for s in cfg.get("sources") or []:
        if s.get("path") and not os.path.isabs(s["path"]):
            s["path"] = os.path.join(BASE, s["path"])
    return cfg


def reset_admin(config_path: str, username: str = "", pw_file: str | None = None) -> int:
    """관리자 계정 복구. 새 임시 비밀번호는 화면에 찍지 않고 파일에 쓴다 (첫 로그인 때 바꾸면 지워짐)."""
    if not os.path.exists(config_path):
        print(f"설정 파일이 없습니다: {config_path}")
        return 1
    with open(config_path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    db = cfg.get("database", "data/sels.db")
    db = db if os.path.isabs(db) else os.path.join(BASE, db)
    if not os.path.exists(db):
        print(f"DB 파일이 없습니다: {db}  (한 번도 실행하지 않았다면 python run.py 로 시작하세요)")
        return 1
    storage = Storage(db)
    try:
        name, password = AuthStore(storage.db, storage.lock, cfg=cfg).reset_admin(username)
    except ValueError as e:
        print(f"초기화하지 못했습니다: {e}")
        return 1
    pw_file = pw_file or os.path.join(BASE, "data", "admin_password.txt")
    os.makedirs(os.path.dirname(pw_file), exist_ok=True)
    write_secret(pw_file, password)
    print(f"관리자 '{name}' 의 비밀번호를 새로 만들어 {pw_file} 에 저장했습니다.")
    print("2단계 인증을 껐고 로그인된 세션을 모두 끊었습니다. 로그인하면 비밀번호를 바꾸라는 화면이 나옵니다.")
    print("로그인 실패로 잠겨 있었다면 15분 뒤에 풀리거나, SelS 를 다시 시작하면 바로 풀립니다.")
    return 0


def llm_info(config_path: str) -> int:
    """PC 사양과 권장 모델을 보여 준다. 설정 파일을 만들거나 고치지 않는다. 마지막 줄은 설치 스크립트가 읽는다."""
    from sels import llm_models
    cfg = {}
    for p in (config_path, os.path.join(BASE, "config.example.yaml")):
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
            break
    d = llm_models.info(cfg.get("llm") or {})
    hw = d["hardware"]
    print(f"이 PC: 메모리 {hw['ram_gb']} GB, 그래픽 메모리 {hw['vram_gb'] or '확인 안 됨'}{' GB' if hw['vram_gb'] else ''}, CPU {hw['cpus']}개")
    for c in d["cases"]:
        mark = "권장" if c["key"] == d["recommended"] else ("가능" if c["fits"] else "사양 부족")
        print(f"  [{mark}] {c['name']}: {c['model']} (내려받기 약 {c['size_gb']:g} GB, 메모리 {c['min_ram_gb']:g} GB 이상 "
              f"또는 그래픽 메모리 {c['min_vram_gb']:g} GB 이상) - {c['note']}")
    if not d["recommended_model"]:
        print("이 PC 는 사양이 부족해 AI 설명 없이 동작합니다. 탐지·차단·대응 안내는 그대로 됩니다.")
    print("MODEL=" + (d["recommended_model"] or ""))
    return 0


def main():
    ap = argparse.ArgumentParser(description="SelS - 로컬 LLM 보안관제")
    ap.add_argument("--config", default=os.path.join(BASE, "config.yaml"))
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--reset-admin", nargs="?", const="", metavar="계정",
                    help="관리자 비밀번호·2단계 인증 초기화 (비밀번호나 OTP 기기를 잃었을 때)")
    ap.add_argument("--llm-info", action="store_true",
                    help="이 PC 사양에 맞는 AI 모델 단계를 보여 줌 (설치 스크립트가 사용)")
    ap.add_argument("--restore", metavar="ZIP", help="백업 파일로 복원 (서버를 멈춘 상태에서 실행)")
    args = ap.parse_args()
    if args.llm_info:
        raise SystemExit(llm_info(args.config))
    if args.reset_admin is not None:
        raise SystemExit(reset_admin(args.config, args.reset_admin))
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    if args.restore:
        done = restore(args.restore, cfg["database"], event_db_path(cfg), args.config)
        print("복원했습니다 (이전 파일은 *.before-restore-* 로 남겨 두었습니다):\n  " + "\n  ".join(done))
        return
    tls = tlscert.prepare(cfg, BASE)
    app, ctx = build(cfg)

    st = ctx["analyzer"].status()
    if st["enabled"] and not st["model_ready"]:
        logging.warning("LLM 준비 안 됨: %s  (룰 기반 탐지/차단은 정상 동작합니다)", st["error"])
    srv = cfg["server"]
    shown = "127.0.0.1" if srv["host"] in ("0.0.0.0", "::") else srv["host"]
    print(f"\n  SelS 대시보드: {srv.get('scheme', 'http')}://{shown}:{srv['port']}")
    print("  SelS 는 보증 없이 무상 제공되며, 사용으로 생긴 손해에 배포자(SELap)는 책임지지 않습니다 — 이용 조건: TERMS.md")
    if tls:
        if tls.get("self_signed", True):
            print("  HTTPS 자체 서명 인증서입니다. 브라우저 경고가 나오면 아래 지문과 같은지 확인하고 진행하세요")
        print(f"  인증서 지문(SHA-256): {tls['fingerprint']}")
    if not ctx["settings"].done:
        print("  처음 설치: 관리자로 로그인하면 알림 메일 설정 화면이 열립니다")
    if ctx["admin_created"]:
        where = cfg.get("_admin_pw_file") or "config.yaml 의 server.password"
        print(f"  최초 관리자 계정: {ctx['admin_name']} / 비밀번호는 {where}"
              " (첫 로그인 때 변경해야 합니다)")
    _r = ctx["responder"]
    _note = f" (화면에서 바꾼 값, 설정 파일은 {_r.config_mode})" if _r.mode_override and _r.mode != _r.config_mode else ""
    print(f"  IPS 모드: {_r.mode}{_note} / 방화벽: {_r.info()['backend']}")
    print(f"  알림: {'켜짐' if ctx['notifier'].enabled else '꺼짐'} / 모듈: {', '.join(sorted(ctx['extras'])) or '-'}\n")
    if not tls and not is_loopback_host(str(srv["host"])):
        logging.warning("대시보드가 암호화(HTTPS) 없이 %s 에 열립니다. 비밀번호·세션·에이전트 등록 정보가 평문으로 "
                        "오갑니다. server.https 를 auto 로 두거나(기본), host 를 127.0.0.1 로 두고 HTTPS "
                        "리버스 프록시를 앞에 두세요.", srv["host"])

    import uvicorn
    # X-Forwarded-For 는 설정한 프록시(server.trusted_proxies)가 보낸 것만 믿는다.
    # 기본값으로 두면 이 PC 의 아무 프로그램이나 접속 IP 를 속여 로그인 잠금과 감사 로그를 흐릴 수 있다.
    proxies = [str(p) for p in (srv.get("trusted_proxies") or [])]
    opts = {"host": srv["host"], "port": int(srv["port"]), "log_level": "warning",
            "proxy_headers": bool(proxies), "forwarded_allow_ips": proxies or None, "server_header": False}
    if tls:
        opts.update(ssl_certfile=tls["cert"], ssl_keyfile=tls["key"])
    uvicorn.run(app, **opts)


def event_db_path(cfg: dict) -> str | None:
    c = cfg.get("event_log") or {}
    if not c.get("enabled", True):
        return None
    p = c.get("path") or os.path.join(os.path.dirname(cfg["database"]), "events.db")
    return p if os.path.isabs(p) else os.path.join(BASE, p)


def build(cfg: dict, start_threads: bool = True):
    """모든 구성요소를 만들고 연결한다. (테스트에서도 사용)"""
    storage = Storage(cfg["database"])
    analyzer = Analyzer(cfg, storage)
    responder = Responder(cfg, storage)
    notifier = EmailNotifier(cfg, storage, analyzer, responder)
    engine = Engine(cfg, storage, analyzer, responder, notifier)
    engine.keep_days = int(cfg.get("retention_days", 90))
    responder.on_pending = notifier.on_pending

    def _fw_restored(n, failed, _n=notifier):
        # 방화벽 규칙이 밖에서 지워져(nft flush ruleset, firewalld reload 등) 차단을 다시 걸었을 때 한 번 알린다
        if not getattr(_n, "active", False):
            return
        lines = ["관제 서버의 방화벽에서 SelS 차단 규칙이 사라져 다시 걸었습니다.",
                 f"다시 건 차단: {n}건, 실패: {failed}건",
                 "방화벽을 다시 불러오거나 규칙을 비우는 작업을 했다면 정상입니다. 한 적이 없다면 누가 방화벽 규칙을 "
                 "지웠는지 확인하세요."]
        if failed:
            lines.append("실패한 차단은 대시보드의 차단 목록에서 확인하고 다시 차단하세요.")
        import html as _html
        _n.send("[SelS] 방화벽 차단 규칙을 다시 걸었습니다", "\n".join(lines),
                _n._wrap("방화벽 차단 규칙 복구", "".join(f"<p>{_html.escape(ln)}</p>" for ln in lines)), 3)
    responder.on_fw_restored = _fw_restored
    if responder.mode_override:
        logging.warning("IPS 모드: 화면에서 바꾼 값 '%s' 적용 중 (설정 파일 ips.mode: %s)", responder.mode,
                        responder.config_mode)

    auth = AuthStore(storage.db, storage.lock, cfg=cfg)
    admin_name = str(cfg["server"].get("username") or "admin")
    try:
        admin_created = auth.ensure_admin(str(cfg["server"]["password"]), admin_name)
    except ValueError as e:
        raise SystemExit(f"[설정 오류] 관리자 계정을 만들 수 없습니다 (server.username/password 확인): {e}") from e
    pw_file = cfg.get("_admin_pw_file")
    if cfg.pop("_admin_pw_new", False) and pw_file:
        if admin_created:
            print(f"[설정] 관리자 비밀번호를 새로 만들어 {pw_file} 에 저장했습니다.")
        else:
            # 관리자 계정이 이미 있으면 방금 만든 비밀번호는 어디에도 쓰이지 않는다.
            # 맞지 않는 비밀번호가 적힌 파일이 남아 헷갈리지 않게 지운다.
            try:
                os.remove(pw_file)
            except OSError:
                pass
            pw_file = None
    auth.bootstrap_pw_file = pw_file
    engine.purge_hooks.append(auth.purge_audit)
    data_dir = os.path.dirname(os.path.abspath(cfg["database"]))
    settings = Settings(data_dir)

    extras: dict = {}
    ev_path = event_db_path(cfg)
    if ev_path:
        evc = cfg.get("event_log") or {}
        eventlog = EventLog(ev_path, keep_days=evc.get("keep_days", 30), max_raw=evc.get("max_line", 4000))
        engine.eventlog = eventlog
        extras["eventlog"] = eventlog
    det = cfg.get("detection") or {}
    if det.get("prompt_injection", True):
        engine.add_detector(InjectionDetector())
    inc_cfg = cfg.get("incidents") or {}
    if inc_cfg.get("enabled", True):
        inc = IncidentTracker(storage.db, storage.lock, engine, float(inc_cfg.get("window_minutes", 60)) * 60,
                              int(inc_cfg.get("escalate_stages", 3)))
        engine.alert_hooks.append(inc.hook)
        extras["incidents"] = inc

    db, lk = storage.db, storage.lock

    def on(section: str, default: bool) -> bool:
        return bool((cfg.get(section) or {}).get("enabled", default))

    if on("sigma", True):
        sc = cfg.get("sigma") or {}
        sp = sc.get("paths") or ["rules/sigma"]
        if isinstance(sp, str):  # 'paths: rules/sigma' 처럼 목록이 아닌 한 줄로 적어도 받는다
            sp = [sp]
        paths = [p if os.path.isabs(p) else os.path.join(BASE, p) for p in map(str, sp)]
        sigma = SigmaEngine(paths, min_level=sc.get("min_level", "low"),
                            disabled_ids=set(sc.get("disabled") or sc.get("disabled_ids") or []))
        stats = sigma.load()
        sigma.stats = stats
        logging.info("Sigma 규칙 %s개 로드 (지원 안 함 %s, 오류 %s)", stats.get("loaded"),
                     stats.get("skipped_unsupported"), len(stats.get("errors") or []))
        engine.add_detector(sigma)
        extras["sigma"] = sigma
    if on("anomaly", True):
        anomaly = AnomalyDetector(db, lk, cfg)
        engine.add_detector(anomaly)
        extras["anomaly"] = anomaly
    ti = ThreatIntel(db, lk, cfg, engine)  # 꺼져 있으면 아무것도 하지 않고 외부 통신도 없음
    if on("threat_intel", False):
        engine.add_detector(ti)
        engine.alert_hooks.append(ti.on_alert)
        extras["threatintel"] = ti
    fim = FIMMonitor(cfg, db, lk, engine) if on("fim", True) else None
    if fim:
        extras["fim"] = fim
    sca = SCARunner(db, lk, engine, (cfg.get("sca") or {}).get("interval_hours", 24)) if on("sca", True) else None
    if sca:
        extras["sca"] = sca
    registry = None
    if on("agents", True):
        registry = AgentRegistry(db, lk, responder, cfg)
        responder.remote_block = lambda ip, reason, mins: registry.remote_block(ip, reason, mins).get("queued", 0)
        responder.remote_unblock = lambda ip: registry.remote_unblock(ip).get("queued", 0)
        responder.isolate_agent = registry.isolate  # 승인된 서버 격리 요청(랜섬웨어 미끼 등)을 에이전트 명령으로
        engine.purge_hooks.append(lambda: registry.purge(engine.keep_days))  # 끝난 명령·지난 등록 토큰 정리
        extras["agents"] = registry
    # 감시 중단 알림 (에이전트·로그 끊김, 디스크 부족)
    health = HealthMonitor(cfg, storage, engine, registry, data_dir) if on("health", True) else None
    if health:
        extras["health"] = health
    # 자동 백업
    backup = BackupManager(cfg, BASE, engine, storage, cfg.get("_config_path"), ev_path) if on("backup", True) else None
    if backup:
        extras["backup"] = backup
    # 클라우드 메일·계정 로그 (Microsoft 365 / Google Workspace) - 설정한 경우에만 외부 통신
    cc = cfg.get("cloud") or {}
    # 랜섬웨어 미끼 파일 / 패치·취약 버전 점검 / 자산 목록 / 관제 기록 위변조 방지
    if on("canary", False):
        # 미끼가 울리면: 즉시 알림 + (그 서버에 에이전트가 있으면) ips.mode 에 따라 격리 또는 격리 승인 대기
        extras["canary"] = canary.CanaryMonitor(cfg, db, lk, engine,
                                                on_trigger=canary.make_trigger(cfg, notifier, registry, responder))
    if on("patches", True):
        extras["patches"] = patches.PatchChecker(cfg, db, lk, engine)
    extras["assets"] = assets.AssetInventory(cfg, db, lk, registry=registry, eventlog=extras.get("eventlog"))
    if on("integrity", True):
        chain = integrity.IntegrityChain(cfg, db, lk, engine)
        extras["integrity"] = chain
        notifier.daily_extras.append(chain.anchor_text)
        _purge = storage.purge

        def purge_with_chain(keep_days, _p=_purge, _c=chain):
            _p(keep_days)
            # 사슬은 경보 보관 기간이 아니라, 작업 기록 보관 기간(auth.audit_retention_days)까지 본 긴 쪽으로 정리한다.
            # 경보 기준으로만 자르면 91일~1년 된 작업 기록이 사슬 밖에 놓여 고치거나 지워도 드러나지 않는다.
            _c.prune_expired()
        storage.purge = purge_with_chain
    # 클라우드 인프라·쿠버네티스 탐지기는 항상 등록 (쿠버네티스 감사 로그는 파일·에이전트로도 들어옴)
    engine.add_detector(CloudInfraDetector(cfg))
    from sels.containers import ensure_detector as _container_detector
    _container_detector(engine)  # 컨테이너(docker events) 위험 실행 탐지 - 에이전트에서 온 것도 함께
    if any((cc.get(k) or {}).get("enabled") for k in ("m365", "google_workspace", "aws", "azure", "gcp")):
        engine.add_detector(CloudDetector(cfg))
        extras["cloud"] = CloudCollector(cfg, storage, engine, BASE)

    # 익히는 기간: 설치 후 2~3주는 자동 차단을 승인 대기로 돌리고, 담당자가 표시한 오탐을 모아 숨김을 제안
    if on("learning", True):
        from sels.learning import LearningPeriod
        extras["learning"] = LearningPeriod(cfg, storage, engine, responder, notifier, analyzer)

    # 관제 화면: 공격 출발지별 행동·나라·노출 판단·차단 지시, 정한 시각의 브리핑
    # 나라 조회(GeoIP)는 관제 화면을 꺼도(soc.enabled: false) AI 분석의 '출발지 나라'에 쓰이므로 따로 만든다.
    # 관제 화면을 켜면 같은 것을 함께 쓴다.
    from sels import geo as _geo
    try:
        geoip = _geo.from_config(cfg, data_dir, BASE)
    except Exception as e:  # noqa: BLE001  나라 정보가 없어도 나머지는 동작해야 한다
        logging.warning("나라 조회(GeoIP) 준비 실패: %s", e)
        geoip = None
    if on("soc", True):
        from sels.soc import SocConsole
        extras["soc"] = SocConsole(cfg, storage, analyzer, notifier, responder, extras.get("eventlog"), geoip)

    # AI 분석에 자산·위협정보·나라·사건 단계를 '신뢰할 수 있는 사실'로 함께 넘긴다 (없는 모듈은 건너뜀)
    from sels import llm_context
    analyzer.context_providers = llm_context.build_providers(
        assets=extras.get("assets"), threatintel=extras.get("threatintel"),
        geo=geoip, incidents=extras.get("incidents"))

    collectors: list = []
    if start_threads:
        analyzer.start()
        responder.start()
        engine.start()
        notifier.start()
        collectors = start_collectors(cfg, engine)
        for mod in (fim, sca, ti, extras.get("eventlog"), health, backup, extras.get("cloud"),
                    extras.get("canary"), extras.get("patches"), extras.get("integrity"), extras.get("soc")):
            if mod is not None:
                mod.start()
        if "anomaly" in extras:
            import atexit
            atexit.register(extras["anomaly"].save)

    app = create_app(cfg, storage, analyzer, responder, engine, collectors, notifier, auth=auth, extras=extras,
                     settings=settings)
    ctx = {"storage": storage, "analyzer": analyzer, "responder": responder, "notifier": notifier,
           "engine": engine, "auth": auth, "extras": extras, "admin_created": admin_created,
           "admin_name": admin_name, "settings": settings}
    return app, ctx


if __name__ == "__main__":
    main()
