"""HTTPS 인증서 자동 준비.

server.https 가 auto(기본) 또는 on 이고 cert_file/key_file 을 따로 지정하지 않았으면
data/tls/ 에 자체 서명 인증서를 만든다. 이미 있으면 그대로 쓰고, 만료 30일 전이면 새로 만든다.
브라우저는 처음 한 번 '안전하지 않음' 경고를 띄운다. 화면에 표시되는 지문(SHA-256)과 같은지 확인하고 진행하면 된다.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import time

from . import pki

log = logging.getLogger("sels.tls")
RENEW_BEFORE = 30 * 86400


def local_names() -> list[str]:
    names = ["localhost", "127.0.0.1", "::1"]
    try:
        hn = socket.gethostname()
        if hn:
            names.append(hn)
            for info in socket.getaddrinfo(hn, None):
                ip = info[4][0].split("%")[0]
                if ip not in names:
                    names.append(ip)
    except OSError:
        pass
    return names


def _restrict(path: str):
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_cert(tls_dir: str, names: list[str] | None = None, bits: int = 2048, now: float | None = None) -> dict:
    """{'cert': 경로, 'key': 경로, 'fingerprint': SHA-256, 'not_after': epoch, 'created': bool}"""
    now = time.time() if now is None else now
    os.makedirs(tls_dir, exist_ok=True)
    cert_path, key_path = os.path.join(tls_dir, "cert.pem"), os.path.join(tls_dir, "key.pem")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        try:
            with open(cert_path, encoding="ascii") as f:
                der = pki.unpem(f.read())
            na = pki.cert_not_after(der)
            if na - now > RENEW_BEFORE:
                return {"cert": cert_path, "key": key_path, "fingerprint": pki.fingerprint(der),
                        "not_after": na, "created": False}
            log.info("HTTPS 인증서 만료가 가까워 새로 만듭니다")
        except Exception as e:  # noqa: BLE001
            log.warning("기존 인증서를 읽지 못해 새로 만듭니다: %s", e)
    names = names or local_names()
    log.info("HTTPS 자체 서명 인증서를 만드는 중 (처음 한 번, 몇 초 걸립니다)")
    key = pki.RSAKey.generate(bits)
    der = pki.self_signed_cert(key, "SelS", names, now=now)
    tmp_key = key_path + ".tmp"
    with open(tmp_key, "w", encoding="ascii") as f:
        f.write(key.pkcs1_pem())
    _restrict(tmp_key)
    os.replace(tmp_key, key_path)
    with open(cert_path, "w", encoding="ascii") as f:
        f.write(pki.pem("CERTIFICATE", der))
    with open(os.path.join(tls_dir, "info.json"), "w", encoding="utf-8") as f:
        json.dump({"names": names, "created": now}, f, ensure_ascii=False)
    return {"cert": cert_path, "key": key_path, "fingerprint": pki.fingerprint(der),
            "not_after": pki.cert_not_after(der), "created": True}


def cert_info(cert_path: str) -> dict:
    with open(cert_path, encoding="ascii") as f:
        der = pki.unpem(f.read())
    return {"fingerprint": pki.fingerprint(der), "not_after": pki.cert_not_after(der)}


def prepare(cfg: dict, base_dir: str) -> dict | None:
    """run.py 에서 호출. HTTPS 를 쓰면 {'cert','key','fingerprint',...}, 안 쓰면 None. cfg['server']['scheme'] 도 맞춘다."""
    srv = cfg.setdefault("server", {})
    mode = str(srv.get("https", "auto")).lower()
    if mode in ("off", "false", "0", "no"):
        srv["scheme"] = "http"
        return None
    cert = srv.get("cert_file") or srv.get("ssl_certfile")
    key = srv.get("key_file") or srv.get("ssl_keyfile")
    if bool(cert) != bool(key):
        raise SystemExit("[설정 오류] server.cert_file 과 server.key_file 은 둘 다 적어야 합니다.")
    if cert and key:
        cert, key = (str(p) if os.path.isabs(str(p)) else os.path.join(base_dir, str(p)) for p in (cert, key))
        for p in (cert, key):
            if not os.path.isfile(p):
                raise SystemExit(f"[설정 오류] 인증서/키 파일을 찾을 수 없습니다: {p}")
        try:
            info = {"cert": cert, "key": key, "created": False, "self_signed": False, **cert_info(cert)}
        except Exception as e:  # noqa: BLE001
            raise SystemExit(f"[설정 오류] 인증서 파일을 읽을 수 없습니다 ({cert}): {e}") from e
    else:
        data_dir = os.path.dirname(os.path.abspath(cfg["database"])) if cfg.get("database") else os.path.join(base_dir, "data")
        info = ensure_cert(os.path.join(data_dir, "tls"))
    srv["scheme"] = "https"
    srv["tls"] = {k: info[k] for k in ("cert", "fingerprint", "not_after")}
    return info
