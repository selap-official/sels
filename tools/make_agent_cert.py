"""풀(pull) 모드 에이전트용 HTTPS 인증서 만들기 (SelS, Apache-2.0).

  python tools/make_agent_cert.py --out agent_tls --name web01 --name 10.0.0.5

agent_tls/cert.pem, agent_tls/key.pem 을 만들고 SHA-256 지문을 출력한다.
두 파일을 에이전트 서버로 옮기고 agent.json 의 listen.cert_file / key_file 에 경로를 넣은 뒤,
관리 화면의 '풀 모드 에이전트 등록'에 지문을 입력한다 (서버는 이 지문과 다른 인증서에는 접속하지 않는다).
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sels import pki  # noqa: E402


def make(out_dir: str, names: list[str], bits: int = 2048, days: int = 825) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    key = pki.RSAKey.generate(bits)
    der = pki.self_signed_cert(key, "SelS Agent", names or ["localhost"], days=days)
    cert_path, key_path = os.path.join(out_dir, "cert.pem"), os.path.join(out_dir, "key.pem")
    tmp = key_path + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        f.write(key.pkcs1_pem())
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, key_path)
    with open(cert_path, "w", encoding="ascii") as f:
        f.write(pki.pem("CERTIFICATE", der))
    return {"cert": cert_path, "key": key_path, "fingerprint": pki.fingerprint(der)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="풀 모드 에이전트 인증서 생성")
    ap.add_argument("--out", default="agent_tls")
    ap.add_argument("--name", action="append", default=[], help="인증서에 넣을 호스트 이름/IP (여러 번 가능)")
    ap.add_argument("--days", type=int, default=825)
    a = ap.parse_args(argv)
    r = make(a.out, a.name, days=a.days)
    print(f"인증서: {r['cert']}\n개인키: {r['key']} (다른 사람이 읽지 못하게 보관)\nSHA-256 지문: {r['fingerprint']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
