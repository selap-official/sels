#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SelS 경량 에이전트 (단일 파일, 표준 라이브러리만 사용, Python 3.8+).

원격 리눅스/윈도우 서버의 로그를 SelS 서버로 보내고, 서버가 서명해 보낸 명령만 실행한다.
  block_ip / unblock_ip       : IP 차단/해제 (ips.enabled)
  isolate_host / unisolate_host: 서버 격리 - SOC 서버·루프백만 통신 허용, 기간이 지나면 자동 해제 (response.isolate)
  kill_process                : PID 또는 실행 파일 전체 경로로 프로세스 강제 종료, 핵심 프로세스는 거부 (response.kill)
그 밖의 어떤 명령도 실행하지 않는다.

사용법:
  python3 sels_agent.py --config agent.json            # 실행 (전경)
  python3 sels_agent.py --config agent.json --enroll   # 등록만 하고 종료
  python3 sels_agent.py --config agent.json --install-service   # 서비스 등록 명령 출력(실행 안 함)
  sudo python3 sels_agent.py --setup-auditd            # (리눅스) auditd 설치 + SelS 감사 규칙 적용
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import logging.handlers
import os
import platform
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import urlparse

VERSION = "1.0.0"
API = "/api/agent"
FILE_KINDS = ("web", "auth", "syslog", "firewall", "suricata", "auditd", "k8s")
CMD_TYPES = ("block_ip", "unblock_ip", "isolate_host", "unisolate_host", "kill_process")
RULE_PREFIX = "SelS_Block_"
MAX_CMD_TTL = 7 * 86400
MAX_MINUTES = 525600
CLOCK_SKEW = 300

log = logging.getLogger("sels-agent")


# ====================================================================== 서명/검증
def body_hash(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def sign_request(secret: str, method: str, path: str, ts, nonce: str, body: bytes) -> str:
    """HMAC-SHA256(secret, METHOD|path|timestamp|nonce|sha256hex(body))"""
    msg = "|".join([method.upper(), path, str(ts), nonce, body_hash(body)]).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sign_command(secret: str, cmd: dict) -> str:
    return hmac.new(secret.encode(), b"cmd|" + canonical_json(cmd).encode(), hashlib.sha256).hexdigest()


def verify_command(secret: str, item, agent_id: str, now: float, seen) -> tuple:
    """서버 명령 검증. 반환 (ok, 사유, cmd). seen 은 이미 처리한 명령 id 모음(dict/set)."""
    if not isinstance(item, dict) or not isinstance(item.get("cmd"), dict) or not isinstance(item.get("sig"), str):
        return False, "형식 오류", None
    cmd = item["cmd"]
    sig = item["sig"].strip().lower()
    # 16진수가 아닌 서명(비 ASCII 포함)은 compare_digest 가 TypeError 를 내므로 먼저 거른다
    if not re.match(r"^[0-9a-f]{64}$", sig) or not hmac.compare_digest(sign_command(secret, cmd), sig):
        return False, "서명 불일치(위조 또는 변조된 명령)", cmd
    cid, created, expires = cmd.get("id"), cmd.get("created"), cmd.get("expires")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (cid, created, expires)):
        return False, "형식 오류(id/created/expires)", cmd
    if cmd.get("agent_id") != agent_id:
        return False, "다른 에이전트용 명령", cmd
    if cmd.get("type") not in CMD_TYPES:
        return False, "지원하지 않는 명령 종류", cmd
    if expires < now:
        return False, "만료된 명령", cmd
    if created > now + CLOCK_SKEW or expires - created > MAX_CMD_TTL:
        return False, "유효 기간이 비정상인 명령", cmd
    if str(cid) in seen or cid in seen:
        return False, "이미 처리한 명령(재전송)", cmd
    return True, "", cmd


# ====================================================================== IP 검증 / 방화벽
ALWAYS_PROTECTED = ["127.0.0.0/8", "::1/128", "0.0.0.0/8", "169.254.0.0/16", "fe80::/10",
                    "224.0.0.0/4", "ff00::/8", "255.255.255.255/32", "::/128"]


def parse_networks(items) -> list:
    out = []
    for n in list(items or []) + ALWAYS_PROTECTED:
        try:
            net = ipaddress.ip_network(str(n).strip(), strict=False)
        except ValueError:
            log.warning("화이트리스트 항목 무시(형식 오류): %s", n)
            continue
        if net not in out:
            out.append(net)
    return out


V6_MIN_PREFIX = 64  # 이보다 넓은 IPv6 대역은 차단하지 않는다 (IPv4 는 대역 차단 없음)


def validate_target_ip(ip, protected) -> str:
    """차단 대상 검증: IP 주소 하나, 또는 /64 이상으로 좁은 IPv6 대역. 문제 있으면 ValueError.

    대역은 보호 목록(이 서버·SOC 서버·화이트리스트)과 '겹치기만 해도' 거부한다.
    """
    if not isinstance(ip, str) or not ip.strip() or len(ip) > 64:
        raise ValueError("IP 주소 하나만 지정할 수 있습니다")
    if "/" in ip:
        addr_s, _, plen_s = ip.strip().partition("/")
        if not re.match(r"^[0-9]{1,3}$", plen_s) or "%" in addr_s:
            raise ValueError("IP 주소 하나만 지정할 수 있습니다")
        base = ipaddress.ip_address(addr_s)
        if base.version != 6 or getattr(base, "ipv4_mapped", None) is not None:
            raise ValueError("IPv4 는 대역으로 차단할 수 없습니다 (IP 주소 하나만 지정)")
        if not V6_MIN_PREFIX <= int(plen_s) <= 128:
            raise ValueError("IPv6 대역은 /%d 보다 넓게 차단할 수 없습니다" % V6_MIN_PREFIX)
        net = ipaddress.ip_network("%s/%s" % (base, plen_s), strict=False)
        if net.prefixlen == 128:
            return validate_target_ip(str(net.network_address), protected)
        if net.is_loopback or net.is_link_local or net.is_unspecified or net.is_multicast:
            raise ValueError("%s 는 차단할 수 없는 대역(루프백/링크로컬/미지정/멀티캐스트)입니다" % net)
        for p in protected:
            if p.version == 6 and p.overlaps(net):
                raise ValueError("%s 대역에 이 에이전트의 보호 목록(%s)이 들어 있어 차단하지 않습니다" % (net, p))
        return str(net)
    addr = ipaddress.ip_address(ip.strip())
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        raise ValueError("%s 는 차단할 수 없는 주소(루프백/링크로컬/미지정/멀티캐스트)입니다" % addr)
    for net in protected:
        if addr.version == net.version and addr in net:
            raise ValueError("%s 는 이 에이전트의 보호 목록(%s)에 있어 차단하지 않습니다" % (addr, net))
    return str(addr)


def pick_backend(name: str) -> str:
    name = (name or "dryrun").lower()
    if name != "auto":
        if name not in ("windows", "nft", "iptables", "dryrun"):
            raise ValueError("알 수 없는 방화벽 백엔드: %s" % name)
        return name
    if os.name == "nt":
        return "windows"
    if shutil.which("nft"):
        return "nft"
    if shutil.which("iptables"):
        return "iptables"
    return "dryrun"


# nft 테이블 이름. SelS 서버(sels/firewall.py)는 `inet sels` 을 쓴다. 예전 에이전트도 같은 이름에
# 같은 체인 이름(input/output)을 다른 우선순위로 만들었기 때문에, 서버와 한 장비에서 돌면 나중에 뜬 쪽의
# 체인 추가가 거부됐다. 에이전트는 따로 `inet sels_agent` 를 쓴다.
NFT_TABLE = "sels_agent"
NFT_OLD_TABLE = "sels"  # 예전 에이전트가 쓰던 이름 (시작할 때 에이전트가 만든 것만 골라 지운다)
NFT_SET_NAMES = ("block4", "block6", "block6net", "blockout4", "blockout6", "blockout6net")
NFT_CHAIN_NAMES = ("input", "forward", "output")
NFT_VERIFY_EVERY = 60.0  # 이 시간이 지나면 다음 차단 때 테이블·체인이 그대로 있는지 다시 확인한다 (초)
# 테이블·체인·집합이 사라졌을 때 나오는 오류 문구
_MISSING_RE = re.compile(r"No such file or directory|No chain/target/match|does not exist", re.I)


def _nft_chain(name: str) -> list:
    return ["nft", "add", "chain", "inet", NFT_TABLE, name,
            "{", "type", "filter", "hook", name, "priority", "0", ";", "policy", "accept", ";", "}"]


NFT_SETUP = [
    ["nft", "add", "table", "inet", NFT_TABLE],
    _nft_chain("input"),
    # forward: 이 서버를 거쳐 컨테이너·가상머신으로 전달되는 연결 (DNAT 뒤에도 출발지는 그대로다)
    _nft_chain("forward"),
    _nft_chain("output"),
    ["nft", "add", "set", "inet", NFT_TABLE, "block4", "{", "type", "ipv4_addr", ";", "}"],
    ["nft", "add", "set", "inet", NFT_TABLE, "block6", "{", "type", "ipv6_addr", ";", "}"],
    # /64 등 IPv6 대역은 interval 집합에 따로 둔다. auto-merge: 겹치는 대역을 넣어도 nft 가 합쳐서 받는다.
    ["nft", "add", "set", "inet", NFT_TABLE, "block6net",
     "{", "type", "ipv6_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"],
    # 나가는 연결 차단용 (ips.block_outbound 또는 서버 명령의 outbound 가 켜진 차단만 여기에 들어간다)
    ["nft", "add", "set", "inet", NFT_TABLE, "blockout4", "{", "type", "ipv4_addr", ";", "}"],
    ["nft", "add", "set", "inet", NFT_TABLE, "blockout6", "{", "type", "ipv6_addr", ";", "}"],
    ["nft", "add", "set", "inet", NFT_TABLE, "blockout6net",
     "{", "type", "ipv6_addr", ";", "flags", "interval", ";", "auto-merge", ";", "}"],
]


def _nft_rule(chain: str, fam: str, side: str, set_name: str) -> tuple:
    return (chain, "@" + set_name,
            ["nft", "add", "rule", "inet", NFT_TABLE, chain, fam, side, "@" + set_name, "drop"])


# (체인, 이미 있는지 볼 표시, 규칙 추가 명령)
_NFT_IN = (("ip", "saddr", "block4"), ("ip6", "saddr", "block6"), ("ip6", "saddr", "block6net"))
_NFT_OUT = (("ip", "daddr", "blockout4"), ("ip6", "daddr", "blockout6"), ("ip6", "daddr", "blockout6net"))
NFT_RULES = ([_nft_rule("input", *r) for r in _NFT_IN] + [_nft_rule("forward", *r) for r in _NFT_IN + _NFT_OUT]
             + [_nft_rule("output", *r) for r in _NFT_OUT])


def nft_legacy_cleanup_argv(listing: str) -> list:
    """예전 에이전트가 `inet sels` 에 만든 것만 지우는 명령 목록. listing 은 `nft -a list table inet sels`.

    SelS 서버도 같은 테이블을 쓰므로 서버 것은 건드리지 않는다.
    - 규칙: 에이전트 집합(@block4 … @blockout6net)을 가리키는 규칙만 handle 번호로 지운다.
      (서버 집합은 blocked4 처럼 이름이 달라서 섞이지 않는다.)
    - 체인 input/output: 위 규칙을 지우고 나면 비고, 우선순위가 0(예전 에이전트 값)일 때만 지운다.
      서버가 만든 체인은 우선순위가 -10 이고, 서버 규칙이 남아 있는 체인도 그대로 둔다.
    - 집합: 에이전트 이름 6개만 지운다.
    """
    chains, sets, cur = {}, [], None
    for raw in listing.splitlines():
        line = raw.strip()
        m = re.match(r"chain (\S+) \{", line)
        if m:
            cur = chains.setdefault(m.group(1), {"prio0": False, "mine": [], "other": 0})
            continue
        m = re.match(r"set (\S+) \{", line)
        if m:
            cur = None
            if m.group(1) in NFT_SET_NAMES:
                sets.append(m.group(1))
            continue
        if line.startswith("}"):
            cur = None
            continue
        if cur is None or not line:
            continue
        if line.startswith("type "):
            cur["prio0"] = bool(re.search(r"priority\s+(0|filter)\s*;", line))
            continue
        h = re.search(r"# handle (\d+)\s*$", line)
        if h and re.search(r"@(?:block|blockout)(?:4|6|6net)\b", line):
            cur["mine"].append(h.group(1))
        else:
            cur["other"] += 1
    out = []
    for name in ("input", "output"):
        ch = chains.get(name)
        if not ch:
            continue
        for handle in ch["mine"]:
            out.append(["nft", "delete", "rule", "inet", NFT_OLD_TABLE, name, "handle", handle])
        if ch["prio0"] and not ch["other"]:
            out.append(["nft", "delete", "chain", "inet", NFT_OLD_TABLE, name])
    for name in sets:
        out.append(["nft", "delete", "set", "inet", NFT_OLD_TABLE, name])
    return out


def _check_target(ip: str):
    """방어적 재검증: 단일 주소 또는 /64 이상 IPv6 대역만 명령 인자가 될 수 있다."""
    if "/" in ip:
        net = ipaddress.ip_network(ip)  # 호스트 비트가 남아 있으면 ValueError
        if net.version != 6 or net.prefixlen < V6_MIN_PREFIX:
            raise ValueError("차단할 수 없는 대역: %s" % ip)
    else:
        ipaddress.ip_address(ip)


def _nft_set(ip: str, out: bool = False) -> str:
    base = "blockout" if out else "block"
    if ":" not in ip:
        return base + "4"
    return base + ("6net" if "/" in ip else "6")


def _rule_name(ip: str, out: bool = False) -> str:
    # Windows 규칙 이름. 대역의 '/' 는 '_' 로 바꾼다. 나가는 쪽은 이름을 달리해 따로 확인·삭제한다.
    return "name=%s%s%s" % (RULE_PREFIX, "Out_" if out else "", ip.replace("/", "_"))


def _ipt_rule(ip: str, verb: str, chain: str, flag: str) -> list:
    # -w: 다른 프로그램이 iptables 잠금을 쥐고 있으면 기다린다 (없으면 그 순간 실패한다)
    return ["ip6tables" if ":" in ip else "iptables", "-w", verb, chain, flag, ip,
            "-m", "comment", "--comment", "sels", "-j", "DROP"]


def build_argv(backend: str, ip: str, add: bool) -> list:
    """들어오는 연결 차단/해제에 쓸 명령 인자 목록들(셸 없이 실행). ip 는 validate_target_ip 를 통과한 값이어야 한다."""
    _check_target(ip)
    if backend == "windows":
        name = _rule_name(ip)
        if add:
            return [["netsh", "advfirewall", "firewall", "add", "rule", name, "dir=in", "action=block",
                     "remoteip=%s" % ip, "enable=yes"]]
        return [["netsh", "advfirewall", "firewall", "delete", "rule", name]]
    if backend == "nft":
        return [["nft", "add" if add else "delete", "element", "inet", NFT_TABLE, _nft_set(ip), "{", ip, "}"]]
    if backend == "iptables":
        return [_ipt_rule(ip, "-I" if add else "-D", "INPUT", "-s")]
    return []  # dryrun


def build_out_argv(backend: str, ip: str, add: bool) -> list:
    """그 주소로 '나가는' 연결 차단/해제 명령 (build_argv 의 반대 방향)."""
    _check_target(ip)
    if backend == "windows":
        name = _rule_name(ip, True)
        if add:
            return [["netsh", "advfirewall", "firewall", "add", "rule", name, "dir=out", "action=block",
                     "remoteip=%s" % ip, "enable=yes"]]
        return [["netsh", "advfirewall", "firewall", "delete", "rule", name]]
    if backend == "nft":
        return [["nft", "add" if add else "delete", "element", "inet", NFT_TABLE, _nft_set(ip, True), "{", ip, "}"]]
    if backend == "iptables":
        return [_ipt_rule(ip, "-I" if add else "-D", "OUTPUT", "-d")]
    return []  # dryrun


def build_fwd_argv(backend: str, ip: str, add: bool, out: bool = False, parent: str = "FORWARD") -> list:
    """컨테이너·가상머신으로 전달되는 연결(FORWARD) 차단/해제 명령. out=True 면 그 주소로 나가는 쪽.

    iptables 만 따로 규칙이 필요하다. parent 는 DOCKER-USER(있을 때) 또는 FORWARD.
    nft 는 forward 체인이 같은 집합을 보므로 명령이 없다. Windows 는 전달 경로를 다루지 않는다.
    """
    _check_target(ip)
    if backend != "iptables":
        return []
    if parent not in ("DOCKER-USER", "FORWARD"):
        raise ValueError("전달 경로 체인 이름 오류: %s" % parent)
    return [_ipt_rule(ip, "-I" if add else "-D", parent, "-d" if out else "-s")]


RUN_TIMEOUT = 30.0  # 명령 하나의 실행 제한 시간 (초)
_run_limit = threading.local()  # 격리처럼 전체 시간 한도가 있는 작업이 명령 하나의 제한 시간을 줄일 때 쓴다


def _run_argv(argv: list):
    limit = getattr(_run_limit, "seconds", None)
    return subprocess.run(argv, capture_output=True, timeout=min(RUN_TIMEOUT, limit) if limit else RUN_TIMEOUT,
                          shell=False)


def _out(p) -> str:
    return ((p.stdout or b"").decode("utf-8", "replace") + " " + (p.stderr or b"").decode("utf-8", "replace")).strip()


def ipt_fwd_parent(tool: str) -> str:
    """전달 경로 규칙을 걸 체인. Docker 는 FORWARD 맨 앞에서 DOCKER-USER 로 보내므로, 있으면 그 안에 건다."""
    try:
        if _run_argv([tool, "-w", "-n", "-L", "DOCKER-USER"]).returncode == 0:
            return "DOCKER-USER"
    except Exception:  # noqa: BLE001
        pass
    return "FORWARD"


def _bounds(target: str) -> tuple:
    n = ipaddress.ip_network(target, strict=False)
    return int(n.network_address), int(n.broadcast_address)


def _elem_ranges(text: str) -> list:
    """`nft list set` 출력의 원소를 (처음, 끝, 원문) 으로 읽는다. 대역(a/b)과 구간(a-b) 모두 받는다."""
    res = []
    m = re.search(r"elements\s*=\s*\{(.*?)\}", text, re.S)
    if not m:
        return res
    for part in m.group(1).split(","):
        tok = part.strip().split()
        if not tok:
            continue
        t = tok[0]
        try:
            if "-" in t:
                a, b = t.split("-", 1)
                lo, hi = int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
            else:
                lo, hi = _bounds(t)
        except ValueError:
            continue
        res.append((lo, hi, t))
    return res


def _range_nets(lo: int, hi: int) -> list:
    if lo > hi:
        return []
    return list(ipaddress.summarize_address_range(ipaddress.IPv6Address(lo), ipaddress.IPv6Address(hi)))


class Firewall:
    def __init__(self, backend: str = "dryrun"):
        self.name = pick_backend(backend)
        self._nft_ready = False
        self._nft_checked = 0.0
        self._legacy_done = False
        self._missing = False      # 방금 실패가 테이블·집합이 없어서였는가
        self._recovering = False
        self._warned = set()
        # 걸어 둔 차단: 대상 -> 나가는 쪽도 막는가. 방화벽 쪽이 밖에서 지워졌을 때 다시 거는 데 쓴다.
        self._want = {}
        # 다시 만든 뒤에 부르는 함수. Agent 가 restore_blocks 를 넣는다 (없으면 _want 로 다시 건다).
        self.on_reset = None

    # ------------------------------------------------------------ nft 준비 / 복구
    def _nft_setup(self, force: bool = False):
        """전용 테이블·체인·집합이 있게 한다. 한 번 확인한 뒤에도 NFT_VERIFY_EVERY 초마다 다시 본다.
        밖에서 지워졌던 것(nft flush ruleset 등)을 다시 만들었으면 걸어 둔 차단도 다시 건다."""
        if self._nft_ready and not force and time.monotonic() - self._nft_checked < NFT_VERIFY_EVERY:
            return
        was_ready = self._nft_ready
        listing = {}
        for chain in NFT_CHAIN_NAMES:
            p = _run_argv(["nft", "list", "chain", "inet", NFT_TABLE, chain])
            listing[chain] = (p.stdout or b"").decode("utf-8", "replace") if p.returncode == 0 else None
        need = [(chain, marker, argv) for chain, marker, argv in NFT_RULES
                if listing[chain] is None or not re.search(re.escape(marker) + r"\b", listing[chain])]
        if need or force:
            self._nft_ready = False
            for argv in NFT_SETUP:
                p = _run_argv(argv)
                if p.returncode != 0 and "auto-merge" in argv:
                    # auto-merge 를 모르는 옛 nft: 표시를 빼고 만든다 (겹치는 대역은 _nft_net 이 따로 정리한다)
                    i = argv.index("auto-merge")
                    p = _run_argv(argv[:i] + argv[i + 2:])
                if p.returncode != 0:
                    raise RuntimeError("nft 초기화 실패: %s" % _out(p)[:200])
            for _chain, _marker, argv in need:
                q = _run_argv(argv)
                if q.returncode != 0:
                    raise RuntimeError("nft 규칙 추가 실패: %s" % _out(q)[:200])
        self._nft_ready = True
        self._nft_checked = time.monotonic()
        if not self._legacy_done:
            self._legacy_done = True
            self._nft_legacy_cleanup()
        if ((was_ready and need) or force) and not self._recovering:
            log.warning("nft: 전용 테이블·체인이 사라져 다시 만들었습니다. 걸어 둔 차단을 다시 겁니다")
            self._reapply()

    def _nft_legacy_cleanup(self):
        """예전 에이전트가 `inet sels` 에 만든 체인·집합을 지운다 (서버 것은 그대로). 실패해도 넘어간다."""
        try:
            p = _run_argv(["nft", "-a", "list", "table", "inet", NFT_OLD_TABLE])
            if p.returncode != 0:
                return
            cmds = nft_legacy_cleanup_argv((p.stdout or b"").decode("utf-8", "replace"))
            if not cmds:
                return
            for argv in cmds:
                q = _run_argv(argv)
                if q.returncode != 0:
                    log.warning("예전 nft 규칙 정리 실패 %s: %s", " ".join(argv[1:]), _out(q)[:160])
            p = _run_argv(["nft", "list", "table", "inet", NFT_OLD_TABLE])
            left = (p.stdout or b"").decode("utf-8", "replace")
            if p.returncode == 0 and not re.search(r"^\s*(chain|set|map|flowtable|counter|quota) ", left, re.M):
                _run_argv(["nft", "delete", "table", "inet", NFT_OLD_TABLE])  # 아무것도 남지 않았을 때만
            log.warning("예전 버전이 nft 테이블 %s 에 만든 규칙을 정리했습니다 (이제 %s 를 씁니다)",
                        NFT_OLD_TABLE, NFT_TABLE)
        except Exception as e:  # noqa: BLE001
            log.warning("예전 nft 규칙 정리 오류: %s", e)

    def _reapply(self):
        self._recovering = True
        try:
            if callable(self.on_reset):
                self.on_reset()
                return
            n = bad = 0
            for ip, outb in list(self._want.items()):
                ok = self._apply_inner(ip, True, bool(outb))[0]
                n, bad = n + int(ok), bad + int(not ok)
            if n or bad:
                log.warning("차단 규칙 다시 걸기 %d건 (실패 %d건)", n, bad)
        except Exception as e:  # noqa: BLE001
            log.warning("차단 규칙 다시 걸기 오류: %s", e)
        finally:
            self._recovering = False

    def verify(self):
        """주기 점검: 걸어 둔 차단이 방화벽에 그대로 있는지 보고, 사라졌으면 다시 건다 (nft·iptables)."""
        if self._recovering:
            return
        try:
            if self.name == "nft":
                if self._nft_ready:
                    self._nft_checked = 0.0
                    self._nft_setup()
            elif self.name == "iptables":
                # 들어오는 쪽(INPUT)뿐 아니라 전달 경로(DOCKER-USER/FORWARD)와 나가는 쪽(OUTPUT) 규칙도 본다
                lost = [ip for ip, outb in list(self._want.items()) if self._ipt_lost(ip, bool(outb))]
                if lost:
                    log.warning("iptables: 차단 규칙 %d건이 사라져 다시 겁니다", len(lost))
                    if callable(self.on_reset):
                        self._reapply()
                    else:
                        for ip in lost:
                            self._apply_inner(ip, True, bool(self._want.get(ip)))
        except Exception as e:  # noqa: BLE001
            log.warning("차단 규칙 점검 오류: %s", e)

    def _ipt_lost(self, ip: str, outb: bool) -> bool:
        """iptables: 이 차단의 규칙 가운데 사라진 것이 있는가 (INPUT, 전달 경로, 나가는 쪽 차단이면 OUTPUT 도)."""
        if self.exists(ip) is False or (outb and self.exists(ip, True) is False):
            return True
        tool = "ip6tables" if ":" in ip else "iptables"
        if tool in self._warned:  # 전달 경로 규칙을 처음부터 넣지 못한 서버: 점검할 때마다 다시 걸지 않는다
            return False
        parent = ipt_fwd_parent(tool)
        for out in ((False, True) if outb else (False,)):
            chk = list(build_fwd_argv("iptables", ip, True, out, parent)[0])
            chk[chk.index("-I")] = "-C"
            if _run_argv(chk).returncode != 0:
                return True
        return False

    # ------------------------------------------------------------ 조회
    def _nft_list(self, set_name: str):
        """집합 내용. 읽지 못하면 None (테이블·집합이 없어서면 _missing 을 켠다)."""
        p = _run_argv(["nft", "list", "set", "inet", NFT_TABLE, set_name])
        if p.returncode != 0:
            if _MISSING_RE.search(_out(p)):
                self._missing = True
            return None
        return (p.stdout or b"").decode("utf-8", "replace")

    def exists(self, ip: str, out: bool = False):
        """이 IP 의 차단 규칙이 방화벽에 있는지 (out=True 면 나가는 쪽 규칙). 알 수 없으면 None."""
        try:
            if self.name == "windows":
                p = _run_argv(["netsh", "advfirewall", "firewall", "show", "rule", _rule_name(ip, out)])
                return p.returncode == 0
            if self.name == "iptables":
                chk = list((build_out_argv if out else build_argv)("iptables", ip, True)[0])
                chk[chk.index("-I")] = "-C"
                return _run_argv(chk).returncode == 0
            if self.name == "nft":
                text = self._nft_list(_nft_set(ip, out))
                if text is None:
                    return False  # 테이블·세트가 없으면 규칙도 없다
                if "/" in ip:  # 대역: 같은 대역이나 그것을 덮는 더 넓은 원소가 있으면 막혀 있는 것이다
                    lo, hi = _bounds(ip)
                    return any(a <= lo and hi <= b for a, b, _ in _elem_ranges(text))
                toks = re.split(r"[\s,{}]+", text)
                return ip in toks
        except Exception:  # noqa: BLE001
            return None
        return None

    # ------------------------------------------------------------ nft 대역(interval 집합)
    def _wanted_nets(self, out: bool, skip: str = "") -> list:
        return [ipaddress.ip_network(t) for t, outb in self._want.items()
                if "/" in t and t != skip and (outb or not out)]

    def _nft_net(self, ip: str, add: bool, out: bool) -> tuple:
        """IPv6 대역을 interval 집합에 넣거나 뺀다. 반환 (ok, 출력).

        넣기: 같은 대역이나 더 넓은 대역이 이미 있으면 그대로 둔다. 더 좁은 대역이 안에 있으면 그것을 빼고
              넓은 대역을 넣는다. 그래도 'File exists' 가 나오면 실제로 덮였는지 다시 읽어 확인한다.
        빼기: 집합의 원소가 지우려는 대역보다 넓으면(더 넓은 차단 안에 있거나 auto-merge 로 합쳐진 경우)
              그 원소를 빼고 남아야 할 부분을 같은 nft 실행에서 다시 넣는다. 요청보다 더 많이 풀지 않는다.
        """
        s = _nft_set(ip, out)
        lo, hi = _bounds(ip)
        text = self._nft_list(s)
        if text is None:
            return (False, "집합 %s 을 읽을 수 없습니다" % s) if add else (True, "")
        ranges = _elem_ranges(text)
        cover = [(a, b, t) for a, b, t in ranges if a <= lo and hi <= b]
        if add:
            if cover:
                return True, ""
            inner = [t for a, b, t in ranges if lo <= a and b <= hi]
            if inner:
                p = self._nft_swap(s, inner, [ip])
            else:
                p = _run_argv(["nft", "add", "element", "inet", NFT_TABLE, s, "{", ip, "}"])
            if p.returncode != 0 and "File exists" in _out(p):
                again = self._nft_list(s)
                if again is not None and any(a <= lo and hi <= b for a, b, _ in _elem_ranges(again)):
                    return True, ""
            if p.returncode != 0 and _MISSING_RE.search(_out(p)):
                self._missing = True
            return p.returncode == 0, _out(p)
        if not cover:
            return True, ""
        a, b, tok = cover[0]
        wanted = self._wanted_nets(out, skip=ip)
        for w in wanted:  # 따로 걸어 둔 더 넓은 차단이 이 원소 전체를 덮고 있으면 건드리지 않는다
            if int(w.network_address) <= a and b <= int(w.broadcast_address):
                return True, ""
        keep = _range_nets(a, lo - 1) + _range_nets(hi + 1, b)
        keep += [w for w in wanted if a <= int(w.network_address) and int(w.broadcast_address) <= b]
        keep = [str(n) for n in ipaddress.collapse_addresses(keep)]
        if not keep:
            p = _run_argv(["nft", "delete", "element", "inet", NFT_TABLE, s, "{", tok, "}"])
        else:
            p = self._nft_swap(s, [tok], keep)
        return p.returncode == 0, _out(p)

    @staticmethod
    def _nft_swap(set_name: str, remove: list, add: list):
        """원소를 빼고 넣는 일을 한 번의 nft 실행(한 묶음)으로 한다: `nft delete element … ; add element …`.
        내용은 검증된 대역과 고정된 이름뿐이다."""
        return _run_argv(["nft", "delete", "element", "inet", NFT_TABLE, set_name, "{", ", ".join(remove), "}", ";",
                          "add", "element", "inet", NFT_TABLE, set_name, "{", ", ".join(add), "}"])

    # ------------------------------------------------------------ 적용
    def _fwd(self, ip: str, add: bool, out: bool) -> bool:
        """iptables: 전달 경로(DOCKER-USER, 없으면 FORWARD) 규칙. 실패해도 들어오는 연결 차단은 유지한다."""
        if self.name != "iptables":
            return True
        tool = "ip6tables" if ":" in ip else "iptables"
        if add:
            argv = build_fwd_argv("iptables", ip, True, out, ipt_fwd_parent(tool))[0]
            chk = list(argv)
            chk[chk.index("-I")] = "-C"
            if _run_argv(chk).returncode == 0:
                return True
            p = _run_argv(argv)
            if p.returncode != 0 and tool not in self._warned:
                self._warned.add(tool)
                log.warning("%s: 전달 경로 차단 규칙을 넣지 못했습니다. 컨테이너로 가는 연결은 막지 못합니다: %s",
                            tool, _out(p)[:160])
            return p.returncode == 0
        ok = True
        for parent in ("DOCKER-USER", "FORWARD"):  # 어디에 걸었든 모두 지운다
            argv = build_fwd_argv("iptables", ip, False, out, parent)[0]
            chk = list(argv)
            chk[chk.index("-D")] = "-C"
            for _ in range(10):
                if _run_argv(chk).returncode != 0:
                    break
                if _run_argv(argv).returncode != 0:
                    ok = False
                    break
        return ok

    def _apply_one(self, ip: str, add: bool, out: bool) -> tuple:
        what = ("나가는 연결 " if out else "") + ("차단" if add else "해제")
        if self.name == "nft" and "/" in ip:
            ok, text = self._nft_net(ip, add, out)
            if ok:
                return True, "%s: %s 성공" % (self.name, what)
            return False, "%s: %s 실패 %s - 관리자(root) 권한인지 확인" % (self.name, what, text[:200])
        argvs = (build_out_argv if out else build_argv)(self.name, ip, add)
        # Windows(netsh add) 는 같은 이름의 규칙을 중복으로 만든다. 있으면 그대로 둔다 (재시작 뒤 복구 때 호출됨).
        if add and self.name in ("iptables", "windows") and self.exists(ip, out):
            fwd = self._fwd(ip, True, out)
            return True, "%s: 이미 규칙이 있음%s" % (self.name, "" if fwd else " (전달 경로 차단은 실패)")
        for argv in argvs:
            p = _run_argv(argv)
            if p.returncode != 0:
                text = _out(p)
                if add and "File exists" in text and self.exists(ip, out):
                    continue  # 이미 들어 있다
                if add and _MISSING_RE.search(text):
                    self._missing = True
                if not add and self.exists(ip, out) is False:
                    self._fwd(ip, False, out)
                    return True, "%s: 차단 규칙이 이미 없습니다" % self.name
                return False, "%s: %s 실패(코드 %s) %s - 관리자(root) 권한인지 확인" % (
                    self.name, what, p.returncode, text[:200])
        fwd = self._fwd(ip, add, out)
        return True, "%s: %s 성공%s" % (self.name, what, "" if fwd or not add else " (전달 경로 차단은 실패)")

    def _apply_inner(self, ip: str, add: bool, outbound: bool) -> tuple:
        if add:
            had = self.exists(ip) if outbound else None
            ok, msg = self._apply_one(ip, True, False)
            if ok and outbound:
                ok2, msg2 = self._apply_one(ip, True, True)
                if not ok2:
                    # 이번에 새로 만든 들어오는 쪽 규칙은 되돌린다 (기록 없는 규칙이 남지 않게). 원래 있던 것은 둔다.
                    if had is False:
                        self._apply_one(ip, False, False)
                    return False, msg2
                msg += " (나가는 연결 포함)"
            return ok, msg
        ok, msg = self._apply_one(ip, False, False)
        if self.exists(ip, True) is not False:
            ok2, msg2 = self._apply_one(ip, False, True)
            if not ok2:
                return False, msg2
        elif self.name == "iptables":
            self._fwd(ip, False, True)  # 나가는 쪽 규칙은 없어도 전달 경로에 남은 것이 있으면 지운다
        return ok, msg

    def apply(self, ip: str, add: bool, outbound: bool = False) -> tuple:
        """차단(add=True)/해제. outbound=True 면 그 주소로 나가는 연결도 막는다.
        해제는 outbound 값과 관계없이 양쪽 방향 규칙을 모두 지운다."""
        what = "차단" if add else "해제"
        if self.name == "dryrun":
            return True, "[dryrun] %s %s%s 시뮬레이션 (실제 방화벽 변경 없음)" % (
                ip, what, " (나가는 연결 포함)" if add and outbound else "")
        try:
            if not add:
                self._want.pop(ip, None)
            if self.name == "nft":
                self._nft_setup()
            self._missing = False
            ok, msg = self._apply_inner(ip, add, outbound)
            if self.name == "nft" and self._missing and not self._recovering:
                # 테이블·집합이 밖에서 지워졌다: 다시 만들고(걸어 둔 차단도 다시 걸고), 차단이면 한 번 더 시도한다
                self._missing = False
                self._nft_setup(force=True)
                if not add or not ok:  # 해제는 다시 한 번: 방금 복구가 이 주소까지 다시 걸었을 수 있다
                    ok, msg = self._apply_inner(ip, add, outbound)
            if ok and add:
                self._want[ip] = bool(outbound) or bool(self._want.get(ip))
            elif not add:
                self._want.pop(ip, None)  # 복구가 다시 적어 넣었을 수 있다
            return ok, msg
        except Exception as e:  # noqa: BLE001
            return False, "%s: 실행 오류 %s" % (self.name, e)


# ====================================================================== 호스트 격리 (isolate_host / unisolate_host)
# 격리 = SOC 서버·루프백(그리고 설정한 예외 주소)만 남기고 이 서버의 모든 송수신을 막는다.
# 해제 명령을 받으려면 SOC 서버와는 계속 통신해야 하므로, 서버 주소를 알 수 없으면 격리하지 않는다.
ISOLATE_NAME = "SelS_Isolate"
NFT_ISO_TABLE = "sels_isolate"
IPT_ISO_IN, IPT_ISO_OUT = "SELS_ISO_IN", "SELS_ISO_OUT"
IPT_ISO_FWD = "SELS_ISO_FWD"  # 컨테이너·가상머신으로 전달되는 연결 (DOCKER-USER, 없으면 FORWARD 에서 점프)
DEFAULT_ISOLATE_MINUTES = 240
MAX_ISOLATE_MINUTES = 7 * 1440
ISOLATE_ALWAYS = ["127.0.0.0/8", "::1/128"]


def parse_allow(items, min_v4: int = 0, min_v6: int = 0) -> list:
    """격리 예외 주소 목록 검증. 너무 넓은 대역(min_v4/min_v6 보다 짧은 접두사)은 ValueError."""
    out = []
    for it in items or []:
        net = ipaddress.ip_network(str(it).strip().split("%")[0], strict=False)
        if net.prefixlen < (min_v4 if net.version == 4 else min_v6):
            raise ValueError("격리 예외 대역이 너무 넓습니다: %s" % net)
        if net not in out:
            out.append(net)
    return out


def isolation_networks(server_ips, extra=()) -> list:
    """격리 중 허용할 네트워크 목록. SOC 서버 주소가 하나도 없으면 ValueError."""
    srv = []
    for ip in server_ips or []:
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            continue
        mapped = getattr(a, "ipv4_mapped", None)
        a = mapped or a
        if a.is_unspecified or a.is_multicast:
            continue
        net = ipaddress.ip_network(a)
        if net not in srv:
            srv.append(net)
    if not srv:
        raise ValueError("SOC 서버 주소를 확인할 수 없어 격리하지 않습니다 (격리하면 해제 명령도 받을 수 없음)")
    out = [ipaddress.ip_network(n) for n in ISOLATE_ALWAYS]
    for n in srv + list(extra or []):
        if n not in out:
            out.append(n)
    return out


def isolation_plan(server_ips, server_port: int, extra=(), dns=(), listen_port=None, dhcp=()) -> tuple:
    """격리 중 허용할 통신. 반환 (모든 포트를 여는 대역 목록, 포트를 제한해 여는 목록).

    - 모든 포트: 루프백과 설정·명령으로 지정한 예외 대역(extra)만.
    - SOC 서버: 서버의 실제 포트(TCP)로만. 풀 모드면 서버가 접속해 오는 이 에이전트의 수신 포트도.
    - DNS 서버: 53번(UDP·TCP)으로만. AD 환경에서는 DNS 서버가 도메인 컨트롤러라서, 주소 전체를 열면
      격리된 서버가 DC 의 SMB·LDAP·RDP 에 계속 닿는다.
    - DHCP 서버(dhcp, Windows 에서만 넘긴다): 주소 갱신(UDP 68 <-> 67)만. 리눅스는 주소와 관계없이 이 포트
      쌍을 여는 규칙이 따로 있어 필요 없다.
    포트 제한 목록의 원소는 (대역, 'tcp'|'udp', 포트, 'remote'|'local'|'dhcp'). remote = 상대 포트,
    local = 이 서버 포트, dhcp = 상대 67번과 이 서버 68번 사이만.
    SOC 서버 주소가 하나도 없으면 ValueError (격리하면 해제 명령도 받을 수 없으므로).
    """
    srv = [n for n in isolation_networks(server_ips) if str(n) not in ISOLATE_ALWAYS]
    open_nets = [ipaddress.ip_network(n) for n in ISOLATE_ALWAYS]
    for n in extra or []:
        if n not in open_nets:
            open_nets.append(n)
    scoped = []

    def add(net, proto, port, side):
        item = (net, proto, int(port), side)
        if not 0 < int(port) < 65536:
            raise ValueError("포트 번호 오류: %s" % port)
        if item not in scoped and not any(net.version == o.version and net.subnet_of(o) for o in open_nets):
            scoped.append(item)

    for n in srv:
        add(n, "tcp", server_port, "remote")
        if listen_port:
            add(n, "tcp", listen_port, "local")
    for ip in dns or []:
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            continue
        if a.is_loopback or a.is_unspecified or a.is_multicast:
            continue
        for proto in ("udp", "tcp"):
            add(ipaddress.ip_network(a), proto, 53, "remote")
    for ip in dhcp or []:
        try:
            a = ipaddress.ip_address(str(ip).split("%")[0])
        except ValueError:
            continue
        if a.version != 4 or a.is_loopback or a.is_unspecified or a.is_multicast or int(a) == 0xFFFFFFFF:
            continue
        add(ipaddress.ip_network(a), "udp", 67, "dhcp")
    return open_nets, scoped


def parse_scoped(items) -> list:
    """상태 파일에 저장한 포트 제한 목록 [[대역, 프로토콜, 포트, 방향], ...] 을 다시 검증해 읽는다."""
    out = []
    for it in items or []:
        net, proto, port, side = it
        if proto not in ("tcp", "udp") or side not in ("remote", "local", "dhcp") or isinstance(port, bool) \
                or not isinstance(port, int) or not 0 < port < 65536 or (side == "dhcp" and (proto, port) != ("udp", 67)):
            raise ValueError("격리 허용 목록 형식 오류: %r" % (it,))
        out.append((ipaddress.ip_network(str(net), strict=False), proto, port, side))
    return out


def _port_complement(ports) -> str:
    """ports 를 뺀 나머지 포트 구간 (netsh 의 remoteport/localport 용). 남는 것이 없으면 빈 문자열."""
    out, cur = [], 0
    for p in sorted(set(int(x) for x in ports)):
        if p > cur:
            out.append("%d-%d" % (cur, p - 1) if p - 1 > cur else str(cur))
        cur = p + 1
    if cur <= 65535:
        out.append("%d-65535" % cur if cur < 65535 else "65535")
    return ",".join(out)


def _scoped_by_net(scoped) -> dict:
    """{대역: {'tcp_remote': {포트}, 'udp_remote': {...}, 'tcp_local': {...}, 'udp_local': {...}}}"""
    by = {}
    for net, proto, port, side in scoped or []:
        by.setdefault(net, {}).setdefault("%s_%s" % (proto, side), set()).add(int(port))
    return by


def complement_ranges(allowed, version: int) -> list:
    """allowed 를 뺀 나머지 주소 구간 목록 (Windows 방화벽 remoteip 용). 구간은 'a-b', 주소 하나면 'a'.

    미지정 주소(0.0.0.0, ::)는 구간에 넣지 않고 그다음 주소부터 시작한다. netsh 가 미지정 주소로 시작하는
    구간이나 처음과 끝이 같은 구간('::-::')을 받지 않으면 격리 규칙 전체가 실패해 되돌려지기 때문이다.
    미지정 주소는 상대 주소가 될 수 없으므로(주소를 받기 전의 출발지로만 쓰인다) 빼도 막는 범위는 같다.
    """
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    top = (1 << (32 if version == 4 else 128)) - 1
    spans = sorted((int(n.network_address), int(n.broadcast_address)) for n in allowed if n.version == version)
    out, cur = [], 1
    for lo, hi in spans:
        if lo > cur:
            out.append((cur, lo - 1))
        cur = max(cur, hi + 1)
    if cur <= top:
        out.append((cur, top))
    return [str(cls(a)) if a == b else "%s-%s" % (cls(a), cls(b)) for a, b in out]


def isolate_cleanup_argv(backend: str) -> list:
    """격리 해제(또는 다시 걸기 전 정리) 명령. 규칙이 없어서 나는 오류는 무시해도 된다."""
    if backend == "windows":
        # 격리 규칙은 수가 많아도 이름이 이 둘뿐이라, 이름으로 지우면 전부 지워진다
        return [["netsh", "advfirewall", "firewall", "delete", "rule", "name=%s_%s" % (ISOLATE_NAME, d)]
                for d in ("In", "Out")]
    if backend == "nft":
        return [["nft", "delete", "table", "inet", NFT_ISO_TABLE]]
    if backend == "iptables":
        out = []
        for tool in ("iptables", "ip6tables"):
            for base, ch in (("INPUT", IPT_ISO_IN), ("OUTPUT", IPT_ISO_OUT)):
                out += [[tool, "-w", "-D", base, "-j", ch], [tool, "-w", "-F", ch], [tool, "-w", "-X", ch]]
            # 전달 경로 점프는 어디에 걸었든(DOCKER-USER 또는 FORWARD) 모두 지운다
            out += [[tool, "-w", "-D", "DOCKER-USER", "-j", IPT_ISO_FWD], [tool, "-w", "-D", "FORWARD", "-j", IPT_ISO_FWD],
                    [tool, "-w", "-F", IPT_ISO_FWD], [tool, "-w", "-X", IPT_ISO_FWD]]
        return out
    return []


# 격리 중에도 IPv6 가 동작하려면 이웃 탐색(ND)이 되어야 한다. 막으면 SOC 서버의 IPv6 주소를 찾지 못해
# 해제 명령도 받을 수 없다. 꼭 필요한 종류만, 홉 제한 255(같은 링크에서 온 것)일 때만 허용한다.
#   133 라우터 요청(RS, 나감) / 134 라우터 광고(RA, 들어옴) / 135 이웃 요청(NS) / 136 이웃 광고(NA)
ND_IN, ND_OUT = (134, 135, 136), (133, 135, 136)
# 멀티캐스트 수신자 탐색(MLD): 스위치가 이웃 요청(멀티캐스트)을 이 서버로 넘겨 주려면 필요. 링크로컬 출발지만.
#   130 질의(들어옴) / 131·143 보고(나감)
MLD_IN, MLD_OUT = (130,), (131, 143)
LINK_LOCAL6 = "fe80::/10"
# 리눅스 격리에서 더 남기는 것 (둘 다 빠져 있으면 격리 중에 IPv6 로 SOC 서버와 통신이 끊길 수 있다)
# - DHCPv6: 주소 임대 갱신. 이 서버의 링크로컬 주소(546)와 DHCPv6 서버·중계기(547) 사이만.
#   요청은 링크로컬 출발지에서 ff02::1:2 로 나가고, 응답은 서버의 링크로컬 주소에서 온다.
# - ICMPv6 오류 알림, 들어오는 것만: 1 도달 불가, 2 패킷이 너무 큼, 3 시간 초과, 4 매개변수 문제.
#   IPv6 는 경로 중간에서 패킷을 쪼개지 않으므로 2번이 막히면 큰 패킷(로그 전송)이 조용히 사라진다.
#   1·3·4 는 SOC 서버에 닿지 못할 때 바로 실패를 알 수 있게 해 준다. 알림을 보낸 장비는 경로의 어느
#   라우터든 될 수 있어 출발지로 좁힐 수 없다. 나가는 쪽은 열지 않으므로 이 서버가 답하지는 못한다.
# '이미 맺어진 연결(established, related) 허용' 규칙은 일부러 두지 않는다. 그런 규칙이 있으면 격리 전에
# 맺어진 연결(공격자의 원격 접속 등)이 격리 뒤에도 그대로 이어진다.
ICMP6_ERRORS_IN = (1, 2, 3, 4)

# ---- Windows 격리 규칙에 쓰는 값 ----
# 주소를 받거나 이웃을 찾는 데 쓰이는 상대 주소. 이 주소들은 통째로 막지 않고, 필요한 것만 남기고 막는다.
#   255.255.255.255        : DHCP 요청(브로드캐스트)
#   fe80::/10, ff02::/16   : 이웃 탐색·라우터 광고·MLD·DHCPv6 (링크 안에서만 쓰는 주소)
WIN_INFRA = ("255.255.255.255/32", LINK_LOCAL6, "ff02::/16")
DHCP4_PORTS, DHCP6_PORTS = (68, 67), (546, 547)  # (이 서버 포트, 상대 포트)
# 이름이 정해진 ICMPv6 종류 전부. 이 가운데 허용할 것(이웃 탐색·MLD)을 뺀 나머지를 종류마다 막는다.
ICMP6_TYPES = tuple(sorted({1, 2, 3, 4, 100, 101, 127, 200, 201, 255} | set(range(128, 162))))
WIN_ICMP6_IN = frozenset(ND_IN + MLD_IN)             # 링크 안 주소에서 들어오는 것
WIN_ICMP6_OUT = frozenset(ND_OUT + MLD_OUT + (132,))  # 링크 안 주소로 나가는 것 (132 = MLD 탈퇴 알림)
WIN_ICMP6_NEIGH = frozenset((135, 136))              # SOC·DNS 서버 주소와는 이웃 요청·광고만
# TCP(6)·UDP(17)·ICMP(1)·ICMPv6(58)는 따로 다루고, 그 밖에 Windows 가 실제로 주고받을 수 있는 IP 프로토콜을 번호마다 막는다.
# 256개 번호를 전부 넣으면 netsh 를 500번 넘게 실행해 격리가 몇 분 걸리므로, 터널·암호화·다른 전송 계층으로
# 쓰이는 번호만 넣는다: IGMP 2, IPIP 4, IPv6-in-IPv4 41, IPv6 경로·조각 43·44, GRE 47, ESP 50, AH 51,
# IPv6 목적지 옵션 60, OSPF 89, IPIP(94), EtherIP 97, PIM 103, IPComp 108, VRRP 112, L2TP 115, SCTP 132, UDPLite 136, MPLS-in-IP 137
WIN_SWEEP_PROTOCOLS = (2, 4, 41, 43, 44, 47, 50, 51, 60, 89, 94, 97, 103, 108, 112, 115, 132, 136, 137)


def isolate_soft(argv: list) -> bool:
    """실패해도 격리를 되돌리지 않는 규칙인가 (Windows 의 프로토콜 번호별·ICMPv6 종류별 차단).
    주소 전체 차단과 TCP·UDP 차단이 먼저 걸리므로, 이 규칙 몇 개가 실패해도 격리 자체는 유지한다.
    수가 많아(100개 남짓) 명령 결과를 알린 뒤에 뒤에서 이어서 넣는다 (Agent._apply_isolation)."""
    return any(re.match(r"^protocol=(\d+|icmpv6:\d+,any)$", a) for a in argv)


# ---- 걸어 둔 격리가 방화벽에 그대로 있는지 보는 읽기 전용 확인 ----
def nft_isolation_intact(listing: str) -> bool:
    """`nft list table inet sels_isolate` 출력에 세 훅(input/output/forward)과 마지막 drop 규칙이 모두 있는가."""
    if not all(re.search(r"hook\s+%s\b" % h, listing) for h in ("input", "output", "forward")):
        return False
    return sum(1 for ln in listing.splitlines() if re.match(r"^\s*drop\s*(#.*)?$", ln)) >= 3


def isolate_check_argv(backend: str, fwd_parent=None, v6: bool = True) -> list:
    """격리가 그대로 있는지 확인하는 명령 목록 (모두 조회만 한다). 하나라도 실패하면 격리가 풀린 것으로 본다.

    - Windows: 규칙 이름으로 조회 (없으면 netsh 가 실패 코드를 낸다). 규칙 수는 출력에서 따로 센다.
    - nft: 격리 테이블 조회. 내용은 nft_isolation_intact() 로 본다.
    - iptables: INPUT/OUTPUT/전달 경로의 점프와 각 체인의 마지막 DROP 을 -C 로 확인.
    """
    if backend == "windows":
        return [["netsh", "advfirewall", "firewall", "show", "rule", "name=%s_%s" % (ISOLATE_NAME, d)]
                for d in ("In", "Out")]
    if backend == "nft":
        return [["nft", "list", "table", "inet", NFT_ISO_TABLE]]
    if backend == "iptables":
        out = []
        for tool in ("iptables", "ip6tables") if v6 else ("iptables",):
            parent = (fwd_parent or {}).get(tool) or "FORWARD"
            if parent not in ("DOCKER-USER", "FORWARD"):
                raise ValueError("전달 경로 체인 이름 오류: %s" % parent)
            w = [tool, "-w", "-C"]
            out += [w + ["INPUT", "-j", IPT_ISO_IN], w + ["OUTPUT", "-j", IPT_ISO_OUT], w + [parent, "-j", IPT_ISO_FWD],
                    w + [IPT_ISO_IN, "-j", "DROP"], w + [IPT_ISO_OUT, "-j", "DROP"], w + [IPT_ISO_FWD, "-j", "DROP"]]
        return out
    return []


def _net_text(net) -> str:
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _minus_ranges(net, holes) -> list:
    """net 에서 holes(그 안의 대역들)를 뺀 나머지를 netsh remoteip 표기로. 뺄 것이 없으면 대역 그대로."""
    holes = [h for h in holes if h.version == net.version and h.subnet_of(net)]
    if not holes:
        return [_net_text(net)]
    cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    out, cur, top = [], int(net.network_address), int(net.broadcast_address)
    for lo, hi in sorted((int(h.network_address), int(h.broadcast_address)) for h in holes):
        if lo > cur:
            out.append((cur, lo - 1))
        cur = max(cur, hi + 1)
    if cur <= top:
        out.append((cur, top))
    return [str(cls(a)) if a == b else "%s-%s" % (cls(a), cls(b)) for a, b in out]


def _win_regions(allowed, by_net) -> list:
    """Windows 격리에서 '필요한 것만 남기고 막을' 주소 묶음들.

    각 묶음: addrs(remoteip 표기 목록), ver, tcp_r/tcp_l/udp_r/udp_l(허용 포트: 상대/이 서버),
    pair((이 서버 포트, 상대 포트) 한 쌍만 허용하는 UDP, 없으면 None), icmp6_in/icmp6_out(허용 ICMPv6 종류).
    """
    def opened(n):
        return any(n.version == o.version and n.subnet_of(o) for o in allowed)

    infra = [n for n in (ipaddress.ip_network(x) for x in WIN_INFRA) if not opened(n)]
    regions = []
    for net, ports in by_net.items():
        if opened(net):
            continue  # 모든 포트를 연 대역 안에 있으면 어떤 차단 규칙에도 넣지 않는다
        r = {"addrs": _minus_ranges(net, list(allowed)), "ver": net.version, "pair": None,
             "tcp_r": set(ports.get("tcp_remote", ())), "tcp_l": set(ports.get("tcp_local", ())),
             "udp_r": set(ports.get("udp_remote", ())), "udp_l": set(ports.get("udp_local", ())),
             "icmp6_in": set(WIN_ICMP6_NEIGH), "icmp6_out": set(WIN_ICMP6_NEIGH)}
        if ports.get("udp_dhcp"):
            r["pair"] = DHCP4_PORTS
        if any(i.version == net.version and net.subnet_of(i) for i in infra):
            # 링크 안 주소에 있는 SOC·DNS 서버(예: fe80:: 주소의 공유기): 이웃 탐색·DHCP 도 함께 남긴다
            r["pair"] = DHCP4_PORTS if net.version == 4 else DHCP6_PORTS
            r["icmp6_in"] |= WIN_ICMP6_IN
            r["icmp6_out"] |= WIN_ICMP6_OUT
        if r["addrs"]:
            regions.append(r)
    for i in infra:
        # SOC·DNS 서버 주소뿐 아니라 '모든 포트를 여는 대역'(isolate_allow 등)도 뺀다. 빼지 않으면
        # fe80::1 이나 fe80::/64 를 허용해도 링크 안 주소용 차단 규칙 100여 개가 그 주소를 그대로 덮는다.
        addrs = _minus_ranges(i, list(by_net) + list(allowed))
        if addrs:
            regions.append({"addrs": addrs, "ver": i.version, "tcp_r": set(), "tcp_l": set(), "udp_r": set(),
                            "udp_l": set(), "pair": DHCP4_PORTS if i.version == 4 else DHCP6_PORTS,
                            "icmp6_in": set(WIN_ICMP6_IN), "icmp6_out": set(WIN_ICMP6_OUT)})
    return regions


def _win_isolate_argv(allowed, by_net) -> list:
    """Windows 격리 규칙. Windows 방화벽은 차단이 허용보다 먼저이고 '차단의 예외'를 둘 수 없으므로,
    남겨야 할 통신을 건드리지 않게 차단 범위를 나눠서 건다. 규칙 이름은 모두 SelS_Isolate_In/Out 이다.

    1) 주소 전체 차단(프로토콜 무관): 허용 대역·SOC/DNS/DHCP 서버·링크 안 주소(WIN_INFRA)를 뺀 나머지 전부.
    2) 남겨 둔 주소마다 TCP·UDP 는 허용한 포트를 뺀 나머지를 차단.
       - SOC·DNS 서버: 정해진 포트만. DHCP 서버와 255.255.255.255: UDP 68<->67 만.
       - fe80::/10, ff02::/16: TCP 전부 차단, UDP 는 DHCPv6(546<->547)만.
    3) 남겨 둔 IPv4 주소로는 ICMP 전부 차단.
    4) 남겨 둔 IPv6 주소로는 ICMPv6 를 종류마다 차단하되 이웃 탐색(133~136)·MLD(130~132, 143)는 남긴다.
       SOC·DNS 서버 주소와는 이웃 요청·광고(135, 136)만 남긴다.
    5) 남겨 둔 주소 전체에 대해 그 밖의 IP 프로토콜(GRE, ESP 등)을 번호마다 차단.
    4)·5) 는 수가 많아 뒤에 두고, 일부가 실패해도 격리를 되돌리지 않는다 (isolate_soft).
    """
    def rule(d, addrs, *extra):
        return ["netsh", "advfirewall", "firewall", "add", "rule", "name=%s_%s" % (ISOLATE_NAME, d.title()),
                "dir=%s" % d, "action=block", "remoteip=%s" % ",".join(addrs)] + list(extra) + \
               ["enable=yes", "profile=any"]

    regions = _win_regions(allowed, by_net)
    kept = list(allowed) + list(by_net) + [ipaddress.ip_network(x) for x in WIN_INFRA]
    out = [rule(d, complement_ranges(kept, 4) + complement_ranges(kept, 6)) for d in ("in", "out")]
    # 허용하는 TCP·UDP 포트가 같은 주소 묶음은 한 규칙에 주소를 함께 적는다 (예: SOC 서버의 IPv4·IPv6 주소,
    # DNS 서버 여러 대). 막는 범위는 같고 netsh 실행 횟수만 준다.
    merged = []
    for r in regions:
        key = (frozenset(r["tcp_r"]), frozenset(r["tcp_l"]), frozenset(r["udp_r"]), frozenset(r["udp_l"]), r["pair"])
        for k, g in merged:
            if k == key:
                g["addrs"] = g["addrs"] + r["addrs"]
                break
        else:
            merged.append((key, dict(r, addrs=list(r["addrs"]))))
    for _key, r in merged:
        # out: 상대 포트로 거른다. in: 이 서버 포트로 거른다. (허용된 연결의 응답은 반대 방향 차단에 걸리지 않는다.)
        for d, key, tkey in (("out", "remoteport", "tcp_r"), ("in", "localport", "tcp_l")):
            ports = r[tkey]
            rest = _port_complement(ports) if ports else ""
            if ports and not rest:
                continue
            out.append(rule(d, r["addrs"], "protocol=tcp", *(["%s=%s" % (key, rest)] if ports else [])))
        for d, key, ukey, pkey in (("out", "remoteport", "udp_r", "localport"), ("in", "localport", "udp_l", "remoteport")):
            ports = set(r[ukey])
            if r["pair"] is None:
                rest = _port_complement(ports) if ports else ""
                if ports and not rest:
                    continue
                out.append(rule(d, r["addrs"], "protocol=udp", *(["%s=%s" % (key, rest)] if ports else [])))
                continue
            # 허용 = (포트가 ports 에 있음) 또는 (이 서버 포트와 상대 포트가 정해진 한 쌍).
            # 차단은 두 규칙으로 나눈다: ① ports 와 그 쌍의 포트를 뺀 나머지, ② 쌍의 반대쪽 포트가 다른 것.
            local, remote = r["pair"]
            mine, other = (remote, local) if d == "out" else (local, remote)
            out.append(rule(d, r["addrs"], "protocol=udp", "%s=%s" % (key, _port_complement(ports | {mine}))))
            second = ["%s=%s" % (pkey, _port_complement({other}))]
            if ports:
                second.append("%s=%s" % (key, _port_complement(ports)))
            out.append(rule(d, r["addrs"], "protocol=udp", *second))
    v4 = [a for r in regions if r["ver"] == 4 for a in r["addrs"]]
    if v4:
        out += [rule(d, v4, "protocol=icmpv4") for d in ("in", "out")]
    for d in ("in", "out"):
        for t in ICMP6_TYPES:
            addrs = [a for r in regions if r["ver"] == 6 and t not in r["icmp6_" + d] for a in r["addrs"]]
            if addrs:
                out.append(rule(d, addrs, "protocol=icmpv6:%d,any" % t))
    every = [a for r in regions for a in r["addrs"]]
    if every:
        for p in WIN_SWEEP_PROTOCOLS:
            out += [rule(d, every, "protocol=%d" % p) for d in ("in", "out")]
    return out


def build_isolate_argv(backend: str, allowed, scoped=(), fwd_parent=None) -> list:
    """격리 명령 목록(셸 없이 실행). allowed 는 모든 포트를 여는 대역, scoped 는 포트를 제한해 여는 목록
    (isolation_plan() 결과). scoped 없이 isolation_networks() 결과만 넘기면 그 대역은 모든 포트가 열린다.
    fwd_parent: iptables 에서 전달 경로 점프를 걸 체인 {"iptables": "DOCKER-USER"|"FORWARD", "ip6tables": …}.

    리눅스(nft·iptables)는 이 서버를 거쳐 컨테이너·가상머신으로 전달되는 연결(forward)도 막는다.
    전달 경로에서는 '모든 포트를 여는 대역'과 주고받는 것만 남긴다 (SOC·DNS 서버 포트는 이 서버 자신만 쓴다).
    """
    v4 = [str(n) for n in allowed if n.version == 4]
    v6 = [str(n) for n in allowed if n.version == 6]
    by_net = _scoped_by_net(scoped)
    if backend == "windows":
        return _win_isolate_argv(list(allowed), by_net)
    if backend == "nft":
        t = NFT_ISO_TABLE
        out = [["nft", "add", "table", "inet", t]]
        for ch, hook in (("in", "input"), ("out", "output"), ("fwd", "forward")):
            # 정책은 accept 로 두고 마지막 규칙으로 drop -> 중간에 실패해도 서버 통신이 먼저 끊기지 않음
            out.append(["nft", "add", "chain", "inet", t, ch, "{", "type", "filter", "hook", hook,
                        "priority", "-10", ";", "policy", "accept", ";", "}"])
        out.append(["nft", "add", "rule", "inet", t, "in", "iif", "lo", "accept"])
        out.append(["nft", "add", "rule", "inet", t, "out", "oif", "lo", "accept"])
        for fam, nets in (("ip", v4), ("ip6", v6)):
            if nets:
                s = ["{", ", ".join(nets), "}"]
                out.append(["nft", "add", "rule", "inet", t, "in", fam, "saddr"] + s + ["accept"])
                out.append(["nft", "add", "rule", "inet", t, "out", fam, "daddr"] + s + ["accept"])
                out.append(["nft", "add", "rule", "inet", t, "fwd", fam, "saddr"] + s + ["accept"])
                out.append(["nft", "add", "rule", "inet", t, "fwd", fam, "daddr"] + s + ["accept"])
        for net, proto, port, side in scoped or []:
            fam = "ip" if net.version == 4 else "ip6"
            pin, pout = ("dport", "sport") if side == "local" else ("sport", "dport")
            out.append(["nft", "add", "rule", "inet", t, "in", fam, "saddr", str(net), proto, pin, str(port), "accept"])
            out.append(["nft", "add", "rule", "inet", t, "out", fam, "daddr", str(net), proto, pout, str(port),
                        "accept"])
        out.append(["nft", "add", "rule", "inet", t, "in", "udp", "sport", "67", "udp", "dport", "68", "accept"])
        out.append(["nft", "add", "rule", "inet", t, "out", "udp", "sport", "68", "udp", "dport", "67", "accept"])
        # DHCPv6 (위 ICMP6_ERRORS_IN 설명 참고): 링크로컬 주소에서 546 <-> 547 만
        out.append(["nft", "add", "rule", "inet", t, "in", "ip6", "saddr", LINK_LOCAL6,
                    "udp", "sport", "547", "udp", "dport", "546", "accept"])
        out.append(["nft", "add", "rule", "inet", t, "out", "ip6", "saddr", LINK_LOCAL6,
                    "udp", "sport", "546", "udp", "dport", "547", "accept"])
        # ICMPv6 오류 알림은 들어오는 것만 (ICMP6_ERRORS_IN 설명 참고)
        out.append(["nft", "add", "rule", "inet", t, "in", "icmpv6", "type",
                    "{", ", ".join(str(x) for x in ICMP6_ERRORS_IN), "}", "accept"])
        for ch, nd, mld in (("in", ND_IN, MLD_IN), ("out", ND_OUT, MLD_OUT)):
            out.append(["nft", "add", "rule", "inet", t, ch, "ip6", "hoplimit", "255", "icmpv6", "type",
                        "{", ", ".join(str(x) for x in nd), "}", "accept"])
            out.append(["nft", "add", "rule", "inet", t, ch, "ip6", "saddr", LINK_LOCAL6, "icmpv6", "type",
                        "{", ", ".join(str(x) for x in mld), "}", "accept"])
        out.append(["nft", "add", "rule", "inet", t, "in", "drop"])
        out.append(["nft", "add", "rule", "inet", t, "out", "drop"])
        out.append(["nft", "add", "rule", "inet", t, "fwd", "drop"])
        return out
    if backend == "iptables":
        out = []
        for tool, nets, ver in (("iptables", v4, 4), ("ip6tables", v6, 6)):
            parent = (fwd_parent or {}).get(tool) or "FORWARD"
            if parent not in ("DOCKER-USER", "FORWARD"):
                raise ValueError("전달 경로 체인 이름 오류: %s" % parent)
            w = [tool, "-w"]  # -w: 다른 프로그램이 iptables 잠금을 쥐고 있으면 기다린다
            out += [w + ["-N", IPT_ISO_IN], w + ["-N", IPT_ISO_OUT], w + ["-N", IPT_ISO_FWD],
                    w + ["-A", IPT_ISO_IN, "-i", "lo", "-j", "ACCEPT"],
                    w + ["-A", IPT_ISO_OUT, "-o", "lo", "-j", "ACCEPT"]]
            for n in nets:
                out += [w + ["-A", IPT_ISO_IN, "-s", n, "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_OUT, "-d", n, "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_FWD, "-s", n, "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_FWD, "-d", n, "-j", "ACCEPT"]]
            for net, proto, port, side in scoped or []:
                if net.version != ver:
                    continue
                pin, pout = ("--dport", "--sport") if side == "local" else ("--sport", "--dport")
                out += [w + ["-A", IPT_ISO_IN, "-s", str(net), "-p", proto, pin, str(port), "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_OUT, "-d", str(net), "-p", proto, pout, str(port), "-j", "ACCEPT"]]
            if tool == "iptables":
                out += [w + ["-A", IPT_ISO_IN, "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_OUT, "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"]]
            else:
                out += [w + ["-A", IPT_ISO_IN, "-s", LINK_LOCAL6, "-p", "udp", "--sport", "547", "--dport", "546",
                             "-j", "ACCEPT"],
                        w + ["-A", IPT_ISO_OUT, "-s", LINK_LOCAL6, "-p", "udp", "--sport", "546", "--dport", "547",
                             "-j", "ACCEPT"]]
                out += [w + ["-A", IPT_ISO_IN, "-p", "ipv6-icmp", "--icmpv6-type", str(x), "-j", "ACCEPT"]
                        for x in ICMP6_ERRORS_IN]
                for ch, nd, mld in ((IPT_ISO_IN, ND_IN, MLD_IN), (IPT_ISO_OUT, ND_OUT, MLD_OUT)):
                    out += [w + ["-A", ch, "-p", "ipv6-icmp", "--icmpv6-type", str(x), "-m", "hl", "--hl-eq", "255",
                                 "-j", "ACCEPT"] for x in nd]
                    out += [w + ["-A", ch, "-s", LINK_LOCAL6, "-p", "ipv6-icmp", "--icmpv6-type", str(x),
                                 "-j", "ACCEPT"] for x in mld]
            out += [w + ["-A", IPT_ISO_IN, "-j", "DROP"], w + ["-A", IPT_ISO_OUT, "-j", "DROP"],
                    w + ["-A", IPT_ISO_FWD, "-j", "DROP"],
                    w + ["-I", "INPUT", "1", "-j", IPT_ISO_IN], w + ["-I", "OUTPUT", "1", "-j", IPT_ISO_OUT],
                    w + ["-I", parent, "1", "-j", IPT_ISO_FWD]]
        return out
    return []  # dryrun


def ipv6_in_use(exists=os.path.exists, read=None) -> bool:
    """이 리눅스 서버에서 IPv6 가 쓰이는가. 커널에 IPv6 가 없거나(/proc/sys/net/ipv6 없음) 전체가 꺼져
    있으면(disable_ipv6 = 1) False. 알 수 없으면 True (쓰이는 것으로 보고 ip6tables 실패를 그냥 넘기지 않는다)."""
    if not exists("/proc/sys/net/ipv6"):
        return False
    path = "/proc/sys/net/ipv6/conf/all/disable_ipv6"
    try:
        txt = read(path) if read else open(path, encoding="ascii", errors="replace").read()
    except OSError:
        return True
    return txt.strip() != "1"


def dhcp_servers() -> list:
    """(Windows) 이 PC 에 주소를 내준 DHCP 서버 주소. 격리 중에도 주소 갱신이 되게 UDP 68<->67 만 남기는 데 쓴다."""
    if os.name != "nt":
        return []
    try:
        p = _run_argv(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                       "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'DHCPEnabled=true' | "
                       "ForEach-Object { $_.DHCPServer }"])
        lines = (p.stdout or b"").decode("utf-8", "replace").split()
    except Exception:  # noqa: BLE001
        lines = []
    out = []
    for s in lines:
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            continue
        if a.version == 4 and not (a.is_loopback or a.is_unspecified or a.is_multicast or int(a) == 0xFFFFFFFF) \
                and str(a) not in out:
            out.append(str(a))
    return out


def dns_servers(read=None) -> list:
    """격리 중에도 SOC 서버 이름을 찾을 수 있도록 DNS 서버 주소를 모은다 (루프백 제외)."""
    out = []
    if os.name == "nt":
        try:
            p = _run_argv(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                           "Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses }"])
            lines = (p.stdout or b"").decode("utf-8", "replace").split()
        except Exception:  # noqa: BLE001
            lines = []
    else:
        lines = []
        for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
            try:
                txt = read(path) if read else open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for ln in txt.splitlines():
                parts = ln.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    lines.append(parts[1])
    for s in lines:
        try:
            a = ipaddress.ip_address(s.split("%")[0])
        except ValueError:
            continue
        if not a.is_loopback and str(a) not in out:
            out.append(str(a))
    return out


# ====================================================================== 프로세스 강제 종료 (kill_process)
# 시스템이 멈추거나 원격 접속·감시가 끊기는 프로세스는 이름으로 막는다 (확장자 .exe 는 빼고 소문자 비교).
CRITICAL_PROCESSES = frozenset({
    "system", "idle", "registry", "secure system", "memory compression", "smss", "csrss", "wininit", "winlogon",
    "services", "lsass", "lsaiso", "svchost", "fontdrvhost", "dwm", "msmpeng", "nissrv", "sense", "mssense",
    "termservice", "spoolsv", "init", "systemd", "kthreadd", "systemd-journald", "systemd-logind",
    "systemd-udevd", "systemd-networkd", "systemd-resolved", "dbus-daemon", "dbus-broker", "sshd", "auditd",
    "rsyslogd", "journald", "containerd", "dockerd", "networkmanager", "polkitd", "agetty", "login",
})
PROTECTED_PIDS = frozenset({0, 1, 2, 4})


def _proc_key(name: str) -> str:
    n = os.path.basename(str(name or "").replace("\\", "/")).strip().lower()
    return n[:-4] if n.endswith(".exe") else n


def build_kill_argv(os_kind: str, pid: int) -> list:
    pid = int(pid)
    if pid <= 0:
        raise ValueError("PID 형식 오류")
    if os_kind == "windows":
        return ["taskkill", "/PID", str(pid), "/F"]
    return ["kill", "-KILL", str(pid)]


def check_kill_target(pid: int, name: str, exe: str, self_pids=()) -> None:
    """죽이면 안 되는 대상이면 ValueError."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid in PROTECTED_PIDS or pid < 0:
        raise ValueError("PID %s 는 시스템 핵심 프로세스라 종료하지 않습니다" % pid)
    if pid in set(self_pids):
        raise ValueError("에이전트 자신은 종료하지 않습니다")
    for n in (name, exe):
        if n and _proc_key(n) in CRITICAL_PROCESSES:
            raise ValueError("%s 는 시스템 핵심 프로세스라 종료하지 않습니다" % _proc_key(n))
    if os.name != "nt" and not exe:
        raise ValueError("실행 파일이 없는 프로세스(커널 스레드)는 종료하지 않습니다")


def validate_image_path(image) -> str:
    if not isinstance(image, str) or not image.strip() or len(image) > 1024 or any(c in image for c in "\r\n\0"):
        raise ValueError("실행 파일 경로 형식 오류")
    image = image.strip()
    if not (image.startswith("/") or (len(image) > 2 and image[1] == ":" and image[2] in "\\/")):
        raise ValueError("실행 파일은 전체 경로로 지정해야 합니다")
    return image


def _same_path(a: str, b: str) -> bool:
    if os.name == "nt":
        return os.path.normcase(os.path.normpath(a or "")) == os.path.normcase(os.path.normpath(b or ""))
    return (a or "") == (b or "")


_PS_PROC = ("$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
            "$p = if ($env:SELS_PID) { Get-Process -Id ([int]$env:SELS_PID) } else "
            "{ Get-Process | Where-Object { $_.Path -eq $env:SELS_IMAGE } }; "
            "ConvertTo-Json -Compress -InputObject @($p | ForEach-Object { @{Id=$_.Id; Name=$_.ProcessName; Path=[string]$_.Path} })")


def _ps_processes(pid=None, image=None) -> list:
    env = dict(os.environ, SELS_PID=str(pid or ""), SELS_IMAGE=str(image or ""))  # 값은 환경 변수로만 전달
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_PROC],
                       capture_output=True, timeout=60, shell=False, env=env)
    txt = (p.stdout or b"").decode("utf-8", "replace").strip().lstrip("﻿")
    v = json.loads(txt) if txt else []
    return [{"pid": int(d["Id"]), "name": d.get("Name") or "", "exe": d.get("Path") or ""}
            for d in (v if isinstance(v, list) else [v]) if isinstance(d, dict)]


def proc_info(pid: int):
    """{'pid','name','exe'} 또는 None(없음)."""
    if os.name == "nt":
        r = _ps_processes(pid=pid)
        return r[0] if r else None
    base = "/proc/%d" % int(pid)
    if not os.path.isdir(base):
        return None
    try:
        with open(base + "/comm", encoding="utf-8", errors="replace") as f:
            name = f.read().strip()
    except OSError:
        name = ""
    try:
        exe = os.readlink(base + "/exe")
    except OSError:
        exe = ""
    return {"pid": int(pid), "name": name, "exe": exe}


def find_processes_by_image(image: str, limit: int = 50) -> list:
    if os.name == "nt":
        return _ps_processes(image=image)[:limit]
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            info = proc_info(int(d))
            if info and info["exe"] and _same_path(info["exe"].replace(" (deleted)", ""), image):
                out.append(info)
                if len(out) >= limit:
                    break
    return out


# ====================================================================== auditd 자동 설정 (리눅스)
AUDIT_RULES_DEST = "/etc/audit/rules.d/sels.rules"


def find_audit_rules(explicit: str = "") -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (explicit, os.path.join(here, "sels.rules"),
              os.path.join(here, "..", "tools", "auditd", "sels.rules")):
        if p and os.path.isfile(p):
            return os.path.abspath(p)
    return ""


def _user_exists(name: str) -> bool:
    try:
        import pwd  # noqa: PLC0415
        pwd.getpwnam(name)
        return True
    except (ImportError, KeyError):
        return False


def render_audit_rules(text: str, exists=os.path.exists, user_exists=_user_exists, realpath=os.path.realpath) -> tuple:
    """이 서버에 없는 경로·계정을 가리키는 줄은 빼서(auditctl 이 중간에 멈추지 않게) (규칙, 뺀 줄) 반환."""
    keep, skipped, seen = [], [], set()
    for ln in text.splitlines():
        s = ln.strip()
        parts = s.split()
        if s.startswith("-w ") and len(parts) >= 2:
            path = parts[1]
            target = path if path.endswith("/") else os.path.dirname(path) or "/"
            if not exists(target):
                skipped.append(s)
                continue
            real = realpath(path.rstrip("/") or "/")
            if real in seen:  # /sbin -> /usr/sbin 같은 링크로 같은 파일을 두 번 감시하지 않음
                skipped.append(s)
                continue
            seen.add(real)
        if s.startswith("-a ") or s.startswith("-A "):
            bad = [p for p in parts if p.startswith("uid=") and not p[4:].lstrip("-").isdigit()
                   and p[4:] != "unset" and not user_exists(p[4:])]
            if bad:
                skipped.append(s)
                continue
        keep.append(ln)
    return "\n".join(keep).rstrip() + "\n", skipped


def auditd_install_argv(which=shutil.which) -> list:
    """auditd 가 없으면 설치 명령, 있으면 빈 목록."""
    if which("auditctl"):
        return []
    if which("apt-get"):
        return [["apt-get", "update", "-q"], ["apt-get", "install", "-y", "-q", "auditd"]]
    if which("dnf"):
        return [["dnf", "install", "-y", "-q", "audit"]]
    if which("yum"):
        return [["yum", "install", "-y", "-q", "audit"]]
    if which("zypper"):
        return [["zypper", "--non-interactive", "install", "audit"]]
    raise RuntimeError("패키지 관리자를 찾지 못했습니다. auditd(audit) 패키지를 직접 설치하세요")


def auditd_load_argv(which=shutil.which, dest: str = AUDIT_RULES_DEST) -> list:
    out = [["systemctl", "enable", "--now", "auditd"]] if which("systemctl") else [["service", "auditd", "start"]]
    out.append(["augenrules", "--load"] if which("augenrules") else ["auditctl", "-R", dest])
    return out


def setup_auditd(rules_path: str = "", dest: str = AUDIT_RULES_DEST, run=None, which=shutil.which,
                 exists=os.path.exists, user_exists=_user_exists, system=None) -> tuple:
    """auditd 설치 -> 규칙 복사 -> 적용. 반환 (ok, 진행 메시지 목록). run 은 argv 실행 함수(시험용 주입)."""
    run = run or (lambda argv: subprocess.run(argv, capture_output=True, timeout=600, shell=False,
                                              env=dict(os.environ, DEBIAN_FRONTEND="noninteractive")))
    msgs = []
    if (system or platform.system()).lower() != "linux":
        return False, ["auditd 는 리눅스 전용입니다"]
    src = find_audit_rules(rules_path)
    if not src:
        return False, ["규칙 파일(sels.rules)을 찾지 못했습니다. 에이전트 옆에 두거나 --rules 로 지정하세요"]
    try:
        for argv in auditd_install_argv(which):
            p = run(argv)
            msgs.append("%s -> %s" % (" ".join(argv), "성공" if p.returncode == 0 else "실패(%s)" % p.returncode))
            if p.returncode != 0 and argv[1] != "update":
                return False, msgs + [_out(p)[:300]]
    except RuntimeError as e:
        return False, msgs + [str(e)]
    with open(src, encoding="utf-8") as f:
        text, skipped = render_audit_rules(f.read(), exists, user_exists)
    if skipped:
        msgs.append("이 서버에 없는 경로/계정이라 뺀 규칙 %d줄" % len(skipped))
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    try:
        os.chmod(tmp, 0o640)
    except OSError:
        pass
    os.replace(tmp, dest)
    msgs.append("규칙 저장: %s" % dest)
    ok = True
    for argv in auditd_load_argv(which, dest):
        p = run(argv)
        good = p.returncode == 0
        msgs.append("%s -> %s" % (" ".join(argv), "성공" if good else "실패(%s) %s" % (p.returncode, _out(p)[:200])))
        ok = ok and (good or argv[0] in ("systemctl", "service"))
    return ok, msgs


# ====================================================================== 디스크 스풀
def spool_files(spool_dir: str) -> list:
    try:
        names = sorted(n for n in os.listdir(spool_dir) if n.endswith(".batch"))
    except OSError:
        return []
    return [os.path.join(spool_dir, n) for n in names]


def spool_size(spool_dir: str) -> int:
    total = 0
    for p in spool_files(spool_dir):
        try:
            total += os.path.getsize(p)
        except OSError:
            pass
    return total


def spool_write(spool_dir: str, data: bytes, max_bytes: int) -> str:
    """배치(gzip 본문)를 순번 파일로 저장. 용량을 넘으면 가장 오래된 배치부터 지운다."""
    os.makedirs(spool_dir, exist_ok=True)
    files = spool_files(spool_dir)
    seq = 1
    if files:
        try:
            seq = int(os.path.basename(files[-1]).split(".")[0]) + 1
        except ValueError:
            seq = len(files) + 1
    path = os.path.join(spool_dir, "%012d.batch" % seq)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    files.append(path)
    total = spool_size(spool_dir)
    dropped = 0
    while total > max_bytes and len(files) > 1:
        old = files.pop(0)
        try:
            total -= os.path.getsize(old)
            os.remove(old)
            dropped += 1
        except OSError:
            pass
    if dropped:
        log.warning("스풀 용량(%d MB) 초과로 오래된 배치 %d개를 삭제했습니다", max_bytes // (1024 * 1024), dropped)
    return path


def spool_read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


# ====================================================================== 상태 파일
def _secure_write(path: str, data: bytes):
    tmp = path + ".tmp"
    if os.name == "nt":
        with open(tmp, "wb") as f:
            f.write(data)
    else:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


class State:
    """agent_id/secret, 수집 위치(checkpoint), 처리한 명령 id, 차단 목록을 저장한다."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.data = {}
        d = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
            if os.name != "nt":
                os.chmod(d, 0o700)
        if os.path.exists(path):
            with open(path, "rb") as f:
                self.data = json.loads(f.read().decode("utf-8") or "{}")
            if os.name != "nt":
                try:
                    if os.stat(path).st_mode & 0o077:
                        os.chmod(path, 0o600)
                        log.warning("상태 파일 권한을 600 으로 고쳤습니다: %s", path)
                except OSError:
                    pass
        for k in ("checkpoints", "seen_cmds", "blocks", "cmd_results", "blocks_out"):
            self.data.setdefault(k, {})
        self.data.setdefault("last_cmd_id", 0)

    def get(self, k, default=None):
        with self.lock:
            return self.data.get(k, default)

    def save(self):
        with self.lock:
            _secure_write(self.path, json.dumps(self.data, ensure_ascii=False, indent=1).encode("utf-8"))

    def update(self, **kw):
        with self.lock:
            self.data.update(kw)
            self.save()


# ====================================================================== 수집기
class Sink:
    """수집기 -> 전송기 인터페이스. event=None 이면 위치(checkpoint)만 기록."""

    def __init__(self, maxsize: int = 20000):
        self.q = queue.Queue(maxsize=maxsize)

    def put(self, event, checkpoint=None):
        self.q.put((event, checkpoint))


class FileSource(threading.Thread):
    def __init__(self, path: str, kind: str, sink: Sink, state: State, from_start: bool = False,
                 interval: float = 1.0):
        super().__init__(name="tail:%s" % os.path.basename(path), daemon=True)
        if kind not in FILE_KINDS:
            raise ValueError("파일 kind 는 %s 중 하나여야 합니다" % (FILE_KINDS,))
        self.path, self.kind, self.sink, self.interval = path, kind, sink, interval
        self.key = "file:" + path
        self.src = hashlib.sha1(path.encode()).hexdigest()[:12]
        cp = (state.get("checkpoints") or {}).get(self.key) or {}
        self.saved_pos, self.saved_ino = cp.get("pos"), cp.get("ino")
        self.from_start = from_start

    def run(self):
        pos, ino, buf, warned = None, None, b"", False
        while True:
            try:
                st = os.stat(self.path)
            except OSError:
                if not warned:
                    log.warning("로그 파일을 기다리는 중: %s", self.path)
                    warned = True
                time.sleep(self.interval * 3)
                continue
            appeared, warned = warned, False
            if pos is None:
                if self.saved_pos is not None and self.saved_ino == st.st_ino and st.st_size >= self.saved_pos:
                    pos = int(self.saved_pos)  # 이전 실행에서 이어서
                else:
                    # 시작할 때 없다가 나중에 생긴 파일은 내용이 전부 새 로그 → 처음부터
                    pos = 0 if (self.from_start or appeared) else st.st_size
            if (ino is not None and st.st_ino != ino) or st.st_size < pos:
                pos, buf = 0, b""  # 회전 또는 잘림
            ino = st.st_ino
            if st.st_size > pos:
                try:
                    with open(self.path, "rb") as f:
                        f.seek(pos)
                        data = f.read(4 * 1024 * 1024)
                    pos += len(data)
                    lines = (buf + data).split(b"\n")
                    buf = lines.pop()
                    if len(buf) > 1024 * 1024:
                        log.warning("줄바꿈 없는 1MB 이상 데이터를 버립니다: %s", self.path)
                        buf = b""
                    lines = [x for x in lines if x.strip()]
                    for i, raw in enumerate(lines):
                        cp = (self.key, {"ino": ino, "pos": pos - len(buf)}) if i == len(lines) - 1 else None
                        self.sink.put({"kind": self.kind, "line": raw.decode("utf-8", "replace").rstrip("\r"),
                                       "src": self.src}, cp)
                    if not lines:
                        self.sink.put(None, (self.key, {"ino": ino, "pos": pos - len(buf)}))
                    continue
                except OSError as e:
                    log.warning("읽기 실패 %s: %s", self.path, e)
            time.sleep(self.interval)


JOURNAL_TS_MAX = 4102444800.0  # 2100-01-01 (UTC). 이보다 뒤의 시각은 잘못된 값으로 본다.


def _stop_proc(p):
    """자식 프로세스를 끝내고 거둔다 (다시 시작할 때 예전 journalctl 이 남지 않게). 이미 끝났으면 거두기만 한다."""
    if p is None:
        return
    try:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=5)
    except Exception as e:  # noqa: BLE001
        log.debug("프로세스 정리 오류: %s", e)
    for f in (getattr(p, "stdout", None), getattr(p, "stderr", None)):
        try:
            if f is not None:
                f.close()
        except Exception:  # noqa: BLE001
            pass


def journal_to_line(d: dict):
    """journalctl -o json 한 줄(dict) -> (kind, syslog 형식 줄) 또는 None."""
    msg = d.get("MESSAGE")
    if isinstance(msg, list):
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    if not isinstance(msg, str) or not msg.strip():
        return None
    # 시각 값이 없거나 말이 안 되면(음수, 너무 큰 수) 지금 시각을 쓴다. 너무 큰 수는 time.localtime 이
    # OSError/OverflowError 를 내는데, 이것을 잡지 않으면 수집기가 같은 기록에서 끝없이 다시 시작한다.
    try:
        ts = int(d.get("__REALTIME_TIMESTAMP")) / 1e6
        if not 0 <= ts <= JOURNAL_TS_MAX:
            ts = time.time()
        lt = time.localtime(ts)
    except (TypeError, ValueError, OverflowError, OSError):
        lt = time.localtime()
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", lt) + time.strftime("%z", lt)
    host = str(d.get("_HOSTNAME") or socket.gethostname()).replace(" ", "_")
    ident = str(d.get("SYSLOG_IDENTIFIER") or d.get("_COMM") or "journal")
    ident = "".join(ch for ch in ident if not ch.isspace() and ch not in ":[") or "journal"
    pid = d.get("_PID") or d.get("SYSLOG_PID")
    tag = "%s[%s]" % (ident, pid) if pid else ident
    msg = msg.replace("\n", " ")
    kind = "firewall" if ("SRC=" in msg and "DST=" in msg) else "auth"
    return kind, "%s %s %s: %s" % (iso, host, tag, msg)


SSHD_PROGS = ("sshd-auth", "sshd-session")  # sshd 와 함께 따라갈 이름


class JournaldSource(threading.Thread):
    def __init__(self, sink: Sink, state: State, identifiers=None, units=None, name: str = "journald"):
        super().__init__(name="journald", daemon=True)
        self.sink, self.identifiers, self.units = sink, list(identifiers or []), list(units or [])
        # OpenSSH 9.8 부터 로그인 줄은 sshd-session(9.9 부터 인증은 sshd-auth) 이름으로 기록된다.
        # 설정에 sshd 만 적혀 있어도 이 이름들을 함께 따라가야 로그인 성공·실패를 놓치지 않는다.
        if "sshd" in [str(i) for i in self.identifiers]:
            self.identifiers += [p for p in SSHD_PROGS if p not in self.identifiers]
        self.key = "journald:" + name
        self.cursor = (state.get("checkpoints") or {}).get(self.key)
        self._bad = 0  # 줄로 바꾸지 못해 건너뛴 기록 수 (처음 몇 번만 알린다)

    def argv(self) -> list:
        a = ["journalctl", "-f", "-o", "json", "--no-pager"]
        a += ["--after-cursor", self.cursor] if self.cursor else ["-n", "0"]
        for i in self.identifiers:
            a += ["-t", str(i)]
        for u in self.units:
            a += ["-u", str(u)]
        return a

    def run(self):
        if not shutil.which("journalctl"):
            log.error("journalctl 이 없어 journald 수집을 끕니다")
            return
        while True:
            self.run_once()
            time.sleep(5)

    def handle_line(self, raw: bytes):
        """journalctl 출력 한 줄 처리. 줄로 바꾸지 못하는 기록이어도 커서는 앞으로 옮긴다
        (옮기지 않으면 다시 시작할 때마다 같은 기록에서 멈춘다)."""
        try:
            d = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return
        if not isinstance(d, dict):
            return
        cur = d.get("__CURSOR")
        cur = cur if isinstance(cur, str) and cur else None
        if cur:
            self.cursor = cur
        try:
            r = journal_to_line(d)
        except Exception as e:  # noqa: BLE001
            r = None
            self._bad += 1
            if self._bad <= 3:
                log.warning("journald 기록 하나를 읽지 못해 건너뜁니다: %s", e)
        cp = (self.key, cur) if cur else None
        if r:
            self.sink.put({"kind": r[0], "line": r[1]}, cp)
        elif cp:
            self.sink.put(None, cp)

    def run_once(self, popen=None):
        """journalctl 을 한 번 띄워 끝날 때까지 읽는다. 어떻게 끝나든 그 프로세스는 끝내고 거둔다."""
        started, p = time.time(), None
        try:
            p = (popen or subprocess.Popen)(self.argv(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
            for raw in p.stdout:
                self.handle_line(raw)
            p.wait()
            err = (p.stderr.read() or b"").decode("utf-8", "replace").strip()
            log.warning("journalctl 종료(코드 %s): %s", p.returncode, err[:200])
            if time.time() - started < 5 and self.cursor:
                log.warning("저장된 journald 커서를 쓸 수 없어 현재 위치부터 다시 읽습니다")
                self.cursor = None
        except Exception as e:  # noqa: BLE001
            log.warning("journald 수집 오류: %s", e)
        finally:
            _stop_proc(p)


DEFAULT_WIN_CHANNELS = {  # 서버(sels/collectors.py)와 같게 유지 (tests/test_win_coverage.py 가 확인)
    "Security": [1100, 1102, 4624, 4625, 4648, 4656, 4657, 4662, 4663, 4672, 4688, 4697, 4698, 4699, 4702, 4704,
                 4719, 4720, 4722, 4724, 4728, 4732, 4738, 4739, 4740, 4742, 4756, 4765, 4768, 4769, 4771, 4776,
                 4781, 4794, 4886, 4887, 5136, 5137, 5140, 5145],
    "System": [104, 7036, 7040, 7045],
    "Microsoft-Windows-Sysmon/Operational": [1, 3, 6, 7, 8, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 25, 26],
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117, 1118, 1119, 1121, 5001, 5007, 5010, 5012, 5013],
    "Microsoft-Windows-TaskScheduler/Operational": [200, 201],
    "Microsoft-Windows-WMI-Activity/Operational": [5857, 5861],
    "Microsoft-Windows-Bits-Client/Operational": [59],
    "Microsoft-Windows-DNS-Client/Operational": [3008],
    "Microsoft-Windows-NTLM/Operational": [8001],
    "Microsoft-Windows-CodeIntegrity/Operational": [3033, 3063],
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": [2004, 2097],
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": [1149],
    "Microsoft-Windows-AppLocker/EXE and DLL": [8004],
    "Microsoft-Windows-AppLocker/MSI and Script": [8004],
}

WIN_ID_BATCH = 20       # XPath 한 번에 넣는 EventID 개수 (약 23개를 넘으면 Windows 가 쿼리를 거부)
WIN_MAX_EVENTS = 1000   # 한 번에 채널·묶음마다 읽는 최대 개수 (남은 것은 다음 주기에 이어서)

PS_SCRIPT = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$res = New-Object System.Collections.ArrayList
$max = __MAX__
$spec = ConvertFrom-Json @'
__SPEC__
'@
foreach ($c in $spec) {
  $err = $null
  $top = Get-WinEvent -LogName $c.name -MaxEvents 1 -ErrorVariable err
  if (-not $top) {
    $why = ''; $msg = ''
    if ($err -and $err.Count -gt 0) { $why = [string]$err[0].FullyQualifiedErrorId; $msg = [string]$err[0].Exception.Message }
    if ($why -like 'NoMatchingEventsFound*') {
      # 로그가 비어 있다(처음부터 비었거나 지워졌다): 책갈피를 0 으로 돌려 새로 쌓이는 것부터 읽는다
      if ([long]$c.last -ne 0) { [void]$res.Add([pscustomobject]@{Channel=$c.name; Bookmark=[long]0}) }
    } else {
      # 채널이 없거나(Sysmon 미설치) 읽을 권한이 없다: 이유를 알려 주고 건너뛴다
      if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
      [void]$res.Add([pscustomobject]@{Channel=$c.name; Error=(($why + ' ' + $msg) -replace '\s+', ' ')})
    }
    continue
  }
  $topId = [long]$top.RecordId
  $last = [long]$c.last
  if ($last -lt 0) { [void]$res.Add([pscustomobject]@{Channel=$c.name; Bookmark=$topId}); continue }
  if ($topId -lt $last) { $last = 0 }  # 로그가 지워졌으면 처음부터
  # EventID 를 묶음별로 묻고 오래된 것부터 읽는다. 어떤 묶음이 상한까지 찼으면
  # 그 묶음의 마지막 번호까지만 내보내고 거기를 책갈피로 삼아 빠지는 이벤트가 없게 한다.
  $evs = @(); $cap = [long]::MaxValue
  foreach ($batch in $c.batches) {
    $ids = ($batch | ForEach-Object { "EventID=$_" }) -join ' or '
    $xp = "*[System[($ids) and EventRecordID > $last]]"
    $part = @(Get-WinEvent -LogName $c.name -FilterXPath $xp -MaxEvents $max -Oldest)
    if ($part.Count -ge $max) { $lr = [long]$part[$part.Count - 1].RecordId; if ($lr -lt $cap) { $cap = $lr } }
    $evs += $part
  }
  $mark = $last
  foreach ($e in ($evs | Where-Object { $_.RecordId -le $cap } | Sort-Object RecordId)) {
    $d = @{}
    try {
      $x = [xml]$e.ToXml()
      foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } }
      # 원격 데스크톱(1149)·WMI(5857/5861)·AppLocker(8004) 등은 값이 UserData 아래에 있다
      if ($x.Event.UserData) {
        foreach ($root in $x.Event.UserData.ChildNodes) {
          foreach ($n in $root.ChildNodes) { if ($n.LocalName -and -not $d.ContainsKey($n.LocalName)) { $d[$n.LocalName] = [string]$n.InnerText } }
        }
      }
    } catch {}
    $m = ''
    if ($d.Count -eq 0) { $m = [string]$e.Message; if ($m.Length -gt 600) { $m = $m.Substring(0, 600) } }
    [void]$res.Add([pscustomobject]@{Channel=$c.name; Id=$e.Id; RecordId=$e.RecordId; Time=$e.TimeCreated.ToString('o');
      Provider=$e.ProviderName; Host=$e.MachineName; Data=$d; Msg=($m -replace '\s+', ' ')})
    if ($e.RecordId -gt $mark) { $mark = [long]$e.RecordId }
  }
  # 고른 EventID 가 없어도 책갈피를 앞으로 (상한에 걸린 경우는 그 지점까지만)
  if ($cap -eq [long]::MaxValue) { $mark = [Math]::Max($mark, $topId) }
  if ($mark -ne [long]$c.last) { [void]$res.Add([pscustomobject]@{Channel=$c.name; Bookmark=$mark}) }
}
ConvertTo-Json -InputObject @($res) -Depth 4 -Compress
"""


def build_ps_script(channels: dict, bookmark: dict, max_events: int = WIN_MAX_EVENTS) -> str:
    """채널별 EventID 를 WIN_ID_BATCH 개씩 나눈 조회 스크립트."""
    spec = [{"name": c, "last": int(bookmark.get(c, -1)),
             "batches": [ids[i:i + WIN_ID_BATCH] for i in range(0, len(ids), WIN_ID_BATCH)]}
            for c, ids in channels.items() if ids]
    return PS_SCRIPT.replace("__SPEC__", json.dumps(spec)).replace("__MAX__", str(int(max_events)))


WIN_POLL_ARGV = ["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"]
WIN_PS_CHANNEL = "microsoft-windows-powershell/operational"
WIN_FAIL_RETRY = (60.0, 3600.0)   # 읽지 못한 채널을 다시 물어보는 간격(초): 처음, 최대 (실패할 때마다 두 배)
WIN_OWN_SCRIPTS = 8               # 자기 스크립트 블록을 가려내려고 기억하는 '최근에 보낸 스크립트' 수


def _squash(text) -> str:
    return " ".join(str(text or "").split())


def ps_stdin_bytes(script: str) -> bytes:
    """PowerShell 표준 입력(-Command -)으로 넘길 바이트.

    - 주석 줄과 빈 줄을 뺀다. 표준 입력은 콘솔 코드 페이지로 읽히므로 ASCII 만 남기고(한글 주석이 깨져 줄이
      합쳐지는 일을 막는다), 빈 줄은 여러 줄 블록의 끝으로 해석되기 때문이다.
    - 마지막에 빈 줄을 붙여야 여러 줄 블록(foreach 등)이 실행된다 (Windows PowerShell 5.1 에서 확인).
    """
    lines = []
    for ln in script.splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        lines.append(re.sub(r"\s+#[^'\"]*$", "", ln.rstrip()))  # 줄 끝 주석 (따옴표가 뒤에 없는 것만)
    return ("\n".join(lines) + "\n\n").encode("ascii")


class WinEventSource(threading.Thread):
    """PowerShell Get-WinEvent 주기 조회. 채널별 RecordId 책갈피를 상태 파일에 저장한다."""

    def __init__(self, sink: Sink, state: State, channels=None, interval: float = 10):
        super().__init__(name="winevent", daemon=True)
        if isinstance(channels, dict):
            ch = {k: [int(i) for i in v] for k, v in channels.items()}
        elif channels:
            ch = {c: DEFAULT_WIN_CHANNELS.get(c, []) for c in channels}
        else:
            ch = dict(DEFAULT_WIN_CHANNELS)
        self.channels = {k: v for k, v in ch.items() if v}
        self.sink, self.interval = sink, float(interval)
        cps = state.get("checkpoints") or {}
        self.bookmark = {c: int(cps.get("winevent:" + c, -1)) for c in self.channels}
        self._failed = {}               # 채널 -> [실패 횟수, 다시 물어볼 시각, 마지막으로 알린 시각]
        self._own = []                  # 최근에 보낸 스크립트 (공백을 정리한 글자)
        self._proc_fail = [0, 0.0, ""]  # PowerShell 실행 자체의 실패: [연속 횟수, 마지막으로 알린 시각, 내용]
        self.dropped_own = 0

    def _due_channels(self, now: float) -> dict:
        return {c: ids for c, ids in self.channels.items() if c not in self._failed or now >= self._failed[c][1]}

    def poll(self, now=None) -> list:
        # 스크립트는 표준 입력으로 넘긴다. -EncodedCommand / -ExecutionPolicy Bypass 는 공격 도구가 흔히 쓰는
        # 실행 방식이라, 주기적으로 쓰면 이 에이전트가 스스로 탐지 규칙에 걸린다 (명령줄에 스크립트도 남지 않는다).
        now = time.time() if now is None else now
        chans = self._due_channels(now)
        if not chans:
            return []
        data = ps_stdin_bytes(build_ps_script(chans, self.bookmark))
        self._own.append(_squash(data.decode("ascii")))
        del self._own[:-WIN_OWN_SCRIPTS]
        kw = {}
        if os.name == "nt":  # 서비스·작업 스케줄러로 돌 때 주기마다 콘솔 창이 깜빡이지 않게
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        p = subprocess.run(WIN_POLL_ARGV, input=data, capture_output=True, timeout=180, shell=False, **kw)
        out, err, rc = getattr(p, "stdout", b""), getattr(p, "stderr", b""), getattr(p, "returncode", 0)
        txt = (out if isinstance(out, (bytes, bytearray)) else b"").decode("utf-8", "replace").strip().lstrip("﻿")
        err = _squash(err.decode("utf-8", "replace") if isinstance(err, (bytes, bytearray)) else "")
        if (isinstance(rc, int) and not isinstance(rc, bool) and rc != 0) or err:
            self._note_proc_failure(rc, err, now)
        else:
            self._proc_fail[0] = 0
        if not txt:
            return []
        v = json.loads(txt)
        return v if isinstance(v, list) else [v]

    def _note_proc_failure(self, rc, err: str, now: float):
        """PowerShell 이 오류 코드나 오류 글을 냈다. 같은 내용은 1시간에 한 번만 알린다."""
        st = self._proc_fail
        st[0] += 1
        what = ("코드 %s %s" % (rc, err[:300])).strip()
        if what != st[2] or now - st[1] >= WIN_FAIL_RETRY[1]:
            st[1], st[2] = now, what
            log.warning("이벤트 로그를 읽는 PowerShell 이 오류를 냈습니다 (%s). 이벤트가 빠질 수 있습니다", what)

    def _note_channel_failure(self, ch: str, why: str, now: float):
        """읽지 못한 채널: 한 번 알리고, 그 채널만 천천히(1분 -> 최대 1시간) 다시 물어본다."""
        st = self._failed.get(ch)
        if st is None:
            st = self._failed[ch] = [0, 0.0, 0.0]
        st[0] += 1
        wait = min(WIN_FAIL_RETRY[0] * (2 ** min(st[0] - 1, 10)), WIN_FAIL_RETRY[1])
        st[1] = now + wait
        if st[0] == 1 or now - st[2] >= WIN_FAIL_RETRY[1]:
            st[2] = now
            log.warning("이벤트 로그 채널 '%s' 을 읽지 못했습니다 (%s). 이 채널의 이벤트는 수집되지 않으며 %d초 뒤 다시 "
                        "확인합니다 (채널이 없으면 정상, 권한 문제면 관리자 권한으로 실행하세요)",
                        ch, _squash(why)[:300] or "이유 없음", int(wait))

    def is_own_script(self, rec: dict) -> bool:
        """이 수집기가 보낸 스크립트가 스크립트 블록 기록(4104)으로 되돌아온 것인가.

        표식 문자열로 가리지 않는다 (공격자가 베껴 쓸 수 있다). '방금 실제로 보낸 스크립트의 한 부분과 글자
        그대로 같고, 파일 경로(Path)가 없는' 기록만 버린다. 같은 글자를 누가 실행해도 그것은 이 조회
        스크립트의 조각일 뿐이라 숨길 것이 없다."""
        if str(rec.get("Channel") or "").lower() != WIN_PS_CHANNEL or rec.get("Id") != 4104:
            return False
        d = rec.get("Data")
        if not isinstance(d, dict) or d.get("Path"):
            return False
        text = _squash(d.get("ScriptBlockText"))
        return bool(text) and any(text in own for own in self._own)

    def handle(self, records, now=None) -> dict:
        """조회 결과를 전송 대기열에 넣고 책갈피를 옮긴다. 반환: 채널별로 받은 이벤트 수."""
        now = time.time() if now is None else now
        per_channel, answered = {}, set()
        for rec in records:
            if not isinstance(rec, dict):
                continue
            ch = rec.get("Channel")
            if ch not in self.bookmark:
                continue
            if "Error" in rec:
                self._note_channel_failure(ch, str(rec.get("Error") or ""), now)
                continue
            answered.add(ch)
            key = "winevent:" + ch
            if "Bookmark" in rec:
                self.bookmark[ch] = int(rec.get("Bookmark") or 0)
                self.sink.put(None, (key, self.bookmark[ch]))
                continue
            rid = int(rec.get("RecordId") or 0)
            if rid > self.bookmark[ch] or rid < self.bookmark[ch] - 1000000:
                self.bookmark[ch] = rid
            per_channel[ch] = per_channel.get(ch, 0) + 1
            if self.is_own_script(rec):
                self.dropped_own += 1
                self.sink.put(None, (key, self.bookmark[ch]))  # 이벤트는 버리고 위치만 옮긴다
                continue
            self.sink.put({"kind": "winevent", "record": rec}, (key, self.bookmark[ch]))
        for ch in answered:
            if self._failed.pop(ch, None):
                log.info("이벤트 로그 채널 '%s' 을 다시 읽기 시작했습니다", ch)
        return per_channel

    def run(self):
        if os.name != "nt":
            log.warning("Windows 가 아니므로 이벤트 로그 수집기를 끕니다")
            return
        while True:
            per_channel: dict = {}
            try:
                per_channel = self.handle(self.poll())
            except Exception as e:  # noqa: BLE001
                log.warning("Windows 이벤트 수집 오류: %s", e)
            # 한 채널이 한도(500건)를 꽉 채웠으면 밀린 것이 더 있으므로 쉬지 않고 이어서 읽는다
            if any(n >= 500 for n in per_channel.values()):
                continue
            time.sleep(self.interval)


# ====================================================================== 컨테이너(Docker) 이벤트
DOCKER_ACTIONS = ("create", "start", "exec_start", "exec_create", "kill", "die", "oom", "destroy", "update")


def docker_inspect_summary(d) -> dict:
    """docker inspect 결과에서 탐지에 필요한 값만 남긴다."""
    if isinstance(d, list):
        d = d[0] if d else {}
    if not isinstance(d, dict):
        return {}
    hc, conf = d.get("HostConfig") or {}, d.get("Config") or {}
    mounts = []
    for m in d.get("Mounts") or []:
        if isinstance(m, dict):
            mounts.append({"src": str(m.get("Source") or "")[:300], "dst": str(m.get("Destination") or "")[:300],
                           "rw": bool(m.get("RW", True))})
    for b in hc.get("Binds") or []:
        parts = str(b).split(":")
        if len(parts) >= 2 and not any(x["src"] == parts[0] and x["dst"] == parts[1] for x in mounts):
            mounts.append({"src": parts[0][:300], "dst": parts[1][:300], "rw": not (len(parts) > 2 and "ro" in parts[2])})
    return {"name": str(d.get("Name") or "").lstrip("/")[:200], "image": str(conf.get("Image") or "")[:300],
            "privileged": bool(hc.get("Privileged")), "cap_add": [str(c) for c in (hc.get("CapAdd") or [])][:40],
            "pid_host": str(hc.get("PidMode") or "") == "host", "net_host": str(hc.get("NetworkMode") or "") == "host",
            "user": str(conf.get("User") or "")[:100], "mounts": mounts[:50]}


class DockerSource(threading.Thread):
    """docker events 를 따라 읽고, 시작된 컨테이너는 docker inspect 로 권한·마운트를 덧붙여 보낸다."""

    def __init__(self, sink: Sink, state: State, popen=None, run=None):
        super().__init__(name="docker", daemon=True)
        self.sink, self.state = sink, state
        self.popen = popen or subprocess.Popen
        self.run_argv = run or _run_argv
        self.cache = {}

    def inspect(self, cid: str) -> dict:
        if cid in self.cache:
            return self.cache[cid]
        try:
            p = self.run_argv(["docker", "inspect", "--type", "container", cid])
            info = docker_inspect_summary(json.loads((p.stdout or b"[]").decode("utf-8", "replace") or "[]"))
        except Exception as e:  # noqa: BLE001
            log.debug("docker inspect 실패 %s: %s", cid, e)
            info = {}
        if len(self.cache) > 500:
            self.cache.clear()
        self.cache[cid] = info
        return info

    def handle(self, raw):
        """docker events JSON 한 개 -> 전송할 항목(dict) 또는 None."""
        if not isinstance(raw, dict) or (raw.get("Type") or "container") != "container":
            return None
        action = str(raw.get("Action") or raw.get("status") or "")
        if action.split(":")[0].strip() not in DOCKER_ACTIONS:
            return None  # health_status 등 잦은 이벤트는 보내지 않음
        actor = raw.get("Actor") or {}
        attrs = actor.get("Attributes") or {}
        cid = str(actor.get("ID") or raw.get("id") or "")[:80]
        if not cid:
            return None
        if action in ("destroy",):
            self.cache.pop(cid, None)
        ev = {"Type": "container", "Action": action[:2000], "id": cid,
              "time": raw.get("time"), "timeNano": raw.get("timeNano"),
              "Actor": {"ID": cid, "Attributes": {k: str(attrs[k])[:300] for k in ("name", "image", "execID", "exitCode")
                                                  if k in attrs}}}
        insp = self.inspect(cid) if action in ("start", "create") or action.startswith("exec_") else None
        return {"kind": "container", "line": json.dumps({"event": ev, "inspect": insp}, ensure_ascii=False)}

    def run(self):
        if not shutil.which("docker"):
            log.warning("docker 명령이 없어 컨테이너 이벤트 수집기를 끕니다")
            return
        backoff = 5
        while True:
            since = (self.state.get("checkpoints") or {}).get("docker:since")
            argv = ["docker", "events", "--format", "{{json .}}", "--filter", "type=container"]
            if since:
                argv += ["--since", str(int(since))]
            try:
                p = self.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
                for line in p.stdout:
                    try:
                        raw = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    item = self.handle(raw)
                    t = raw.get("time") if isinstance(raw, dict) else None
                    cp = ("docker:since", int(t) + 1) if isinstance(t, int) else None
                    if item is not None:
                        self.sink.put(item, cp)
                    elif cp:
                        self.sink.put(None, cp)
                    backoff = 5
                p.wait()
            except Exception as e:  # noqa: BLE001
                log.warning("docker events 오류: %s", e)
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)


# ====================================================================== 수집 대상 자동 찾기
def detect_sources(system: str = "", exists=os.path.exists, which=shutil.which) -> list:
    """이 서버에 있는 로그를 찾아 sources 목록을 만든다 (설정의 "sources": "auto" 또는 생략 시)."""
    system = (system or platform.system()).lower()
    out = []
    if system == "windows":
        out.append({"type": "winevent", "interval": 10})  # 채널은 DEFAULT_WIN_CHANNELS
        root = os.environ.get("SystemRoot", "C:\\Windows")
        fw = os.path.join(root, "System32", "LogFiles", "Firewall", "pfirewall.log")
        if exists(fw):
            out.append({"type": "file", "kind": "firewall", "path": fw})
        for p in ("C:\\xampp\\apache\\logs\\access.log", "C:\\Apache24\\logs\\access.log", "C:\\nginx\\logs\\access.log"):
            if exists(p):
                out.append({"type": "file", "kind": "web", "path": p})
        return out
    auth = next((p for p in ("/var/log/auth.log", "/var/log/secure") if exists(p)), None)
    if auth:
        out.append({"type": "file", "kind": "auth", "path": auth})
    elif exists("/run/systemd/journal") or exists("/var/log/journal"):
        out.append({"type": "journald", "identifiers": ["sshd", "sshd-session", "sshd-auth", "sudo", "su", "useradd", "usermod", "passwd"]})
    for p in ("/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log"):
        if exists(p):
            out.append({"type": "file", "kind": "web", "path": p})
    for p, kind in (("/var/log/ufw.log", "firewall"), ("/var/log/suricata/eve.json", "suricata"),
                    ("/var/log/audit/audit.log", "auditd"), ("/var/log/kubernetes/audit.log", "k8s")):
        if exists(p):
            out.append({"type": "file", "kind": kind, "path": p})
    if which("docker") and (exists("/var/run/docker.sock") or exists("/run/docker.sock")):
        out.append({"type": "docker"})
    return out


def resolve_sources(cfg_sources, detect=detect_sources) -> list:
    """설정의 sources 해석: 없음/"auto" -> 자동, 목록 안의 {"type":"auto"} -> 자동 결과를 더함(같은 경로는 한 번)."""
    if cfg_sources is None or cfg_sources == "auto":
        return detect()
    if not isinstance(cfg_sources, list):
        raise SystemExit('sources 는 목록 또는 "auto" 여야 합니다')
    out, auto = [], False
    for s in cfg_sources:
        if isinstance(s, dict) and s.get("type") == "auto":
            auto = auto or s.get("enabled", True)
        elif isinstance(s, dict):
            out.append(s)
    if auto:
        have = {(s.get("type"), s.get("path")) for s in out}
        out += [d for d in detect() if (d.get("type"), d.get("path")) not in have
                and not (d["type"] in ("winevent", "journald", "docker") and any(s.get("type") == d["type"] for s in out))]
    return out


# ====================================================================== 풀(pull) 모드 수신기
# 에이전트가 서버로 나갈 수 없는 망(예: DMZ -> 내부망 차단)에서는 서버가 에이전트에 HTTPS 로 접속해
# 로그를 가져가고 명령을 건넨다. 서버는 에이전트 인증서 지문(SHA-256)을 고정(pinning)해 확인하고,
# 요청은 서버가 같은 secret 으로 서명(방향 표시 "SRV"), 응답은 에이전트가 서명("AGT", 요청 nonce 에 묶임)한다.
PULL_PATH = "/sels/v1/exchange"
NONCE_OK = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
SIG_OK = re.compile(r"^[0-9a-f]{64}$")


def cert_fingerprint_pem(path: str) -> str:
    with open(path, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


class _PullHandler(BaseHTTPRequestHandler):
    server_version = "SelS-Agent"
    sys_version = ""
    timeout = 30

    def setup(self):
        self.request.settimeout(self.timeout)
        self.request.do_handshake()  # TLS 핸드셰이크는 요청 스레드에서 (느린 접속이 다른 접속을 막지 않게)
        super().setup()

    def log_message(self, fmt, *args):  # 기본 stderr 출력 대신 로거
        log.debug("pull %s - %s", self.client_address[0], fmt % args)

    def _send(self, status: int, headers: dict, body: bytes):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, {"Content-Type": "text/plain"}, b"not found")

    def do_POST(self):
        if self.path != PULL_PATH:
            return self._send(404, {"Content-Type": "text/plain"}, b"not found")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > 4 * 1024 * 1024:
            return self._send(413, {"Content-Type": "text/plain"}, b"too large")
        body = self.rfile.read(n)
        status, headers, out = self.server.agent.pull_exchange(self.client_address[0], self.headers, body)
        self._send(status, headers, out)


class PullServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, agent, host: str, port: int, cert: str, key: str):
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.address_family = fam
        super().__init__((host, int(port)), _PullHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
        self.agent = agent

    def handle_error(self, request, client_address):  # 끊긴 접속·잘못된 TLS 는 조용히 기록만
        log.debug("풀 수신 오류 from %s: %s", client_address[0], sys.exc_info()[1])


# ====================================================================== 에이전트
def _event_size(ev) -> int:
    """전송할 때의 대략적인 크기(바이트). 한글은 UTF-8 로 3바이트이므로 넉넉히 잡는다."""
    try:
        if isinstance(ev, dict) and isinstance(ev.get("line"), str):
            return len(ev["line"]) * 3 + 64
        return len(json.dumps(ev, ensure_ascii=False)) * 3
    except (TypeError, ValueError):
        return 4096


def _uptime() -> int:
    try:
        if os.name == "nt":
            import ctypes  # noqa: PLC0415
            k = ctypes.windll.kernel32
            k.GetTickCount64.restype = ctypes.c_uint64
            return int(k.GetTickCount64() // 1000)
        with open("/proc/uptime") as f:
            return int(float(f.read().split()[0]))
    except Exception:  # noqa: BLE001
        return -1


BLOCK_VERIFY_EVERY = 300.0  # 걸어 둔 차단이 방화벽에 그대로 있는지 점검하는 간격 (초)
ISOLATE_VERIFY_EVERY = 60.0  # 걸어 둔 격리가 방화벽에 그대로 있는지 점검하는 간격 (초). 조회 명령 몇 개뿐이다.
# 격리 명령의 전체 시간 한도 (초). 풀 모드에서 서버가 응답을 기다리는 시간(60초)보다 짧아야 한다.
# 한도 안에 꼭 필요한 규칙을 다 걸지 못하면 실패로 보고 되돌린다.
ISOLATE_HARD_SECONDS = 45.0
# Windows 에서 뒤에서 이어서 넣는 규칙(프로토콜 번호별·ICMPv6 종류별)의 전체 시간 한도 (초)
ISOLATE_SOFT_SECONDS = 300.0


class Agent:
    def __init__(self, cfg: dict, cfg_path: str = ""):
        self.cfg = cfg
        url = str(cfg.get("server_url") or "").rstrip("/")
        u = urlparse(url)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise SystemExit("server_url 이 올바르지 않습니다 (예: https://soc.example.local:8787)")
        if u.scheme == "http":
            if not cfg.get("allow_insecure_http"):
                raise SystemExit("server_url 이 http 입니다. 비밀키가 평문으로 오갈 수 있어 거부합니다. "
                                 "https 를 쓰거나 시험 환경이면 allow_insecure_http: true 로 설정하세요.")
            log.warning("!!! 경고: 암호화되지 않은 http 로 통신합니다. 시험 환경에서만 사용하세요 !!!")
        self.base = url
        self.ctx = None
        if u.scheme == "https":
            self.ctx = ssl.create_default_context(cafile=cfg.get("ca_file") or None)
            if cfg.get("insecure_skip_verify"):
                for _ in range(3):
                    log.warning("!!! 경고: TLS 인증서 검증을 끕니다 (insecure_skip_verify). "
                                "중간자 공격에 노출됩니다. 실습/시험 환경에서만 사용하세요 !!!")
                self.ctx.check_hostname = False
                self.ctx.verify_mode = ssl.CERT_NONE
        base_dir = os.path.dirname(os.path.abspath(cfg_path)) if cfg_path else os.getcwd()
        sd = cfg.get("state_dir") or os.path.join(base_dir, "agent_state")
        self.state_dir = sd if os.path.isabs(sd) else os.path.join(base_dir, sd)
        self.state = State(os.path.join(self.state_dir, "state.json"))
        self.spool_dir = os.path.join(self.state_dir, "spool")
        self.spool_max = int(float(cfg.get("spool_max_mb", 50)) * 1024 * 1024)
        self.send_interval = float(cfg.get("send_interval", 5))
        self.max_batch = int(cfg.get("max_batch", 2000))
        self.hb_interval = float(cfg.get("heartbeat_interval", 60))
        self.cmd_interval = float(cfg.get("command_interval", 15))
        self.hostname = socket.gethostname()
        # 시계 보정은 둘로 나눈다.
        #  clock_offset : 차단·격리 만료에 쓰는 시계. 서명으로 확인된 서버 시각으로만, ±CLOCK_SKEW 안에서만 바뀐다.
        #  _sign_offset : 요청 서명에 넣는 시각 전용. 서명 없는 401 응답(server_time)으로도 바뀐다.
        #                 속여도 요청이 거부될 뿐, 차단·격리가 일찍 풀리지는 않는다.
        self.clock_offset = 0.0
        self._sign_offset = None
        self._deadlines = {}  # 만료 기한(단조 시계): 키 -> (상태에 적힌 만료 시각, time.monotonic() 기준 기한)
        ips = cfg.get("ips") or {}
        self.ips_enabled = bool(ips.get("enabled", False))
        self.block_outbound = bool(ips.get("block_outbound", False))  # 차단한 주소로 나가는 연결도 막기
        self.fw = Firewall(ips.get("backend", "dryrun"))
        # 방화벽 쪽 테이블이 밖에서 지워졌다가 다시 만들어지면, 상태 파일의 차단 목록으로 다시 건다
        self.fw.on_reset = self.restore_blocks
        self._next_verify = time.monotonic() + BLOCK_VERIFY_EVERY
        # 격리: 규칙을 걸고·풀고·점검하는 일은 한 번에 하나만 (명령 처리, 주 루프, 뒤에서 도는 규칙 추가가 겹치지 않게)
        self._iso_lock = threading.RLock()
        self._iso_cancel = None   # 뒤에서 도는 규칙 추가를 멈추게 하는 신호 (threading.Event)
        self._iso_thread = None
        self._iso_soft = {"pending": 0, "failed": 0}  # 뒤에서 넣는 규칙: 남은 수, 넣지 못한 수
        self._iso_problem = ""    # 사라진 격리 규칙을 다시 걸지 못했을 때의 내용
        self._next_iso_verify = time.monotonic() + ISOLATE_VERIFY_EVERY
        self._whitelist = list(ips.get("whitelist") or [])
        self._soc_resolved = False
        self.protected = parse_networks(self._whitelist + self._self_addresses())
        self.sink = Sink(int(cfg.get("max_queue", 20000)))
        self.sources = []
        self.stats = {"sent": 0, "dropped": 0}
        self._fail = 0
        self._next_try = 0.0
        self._unblock_retry = {}
        self.max_batch_bytes = int(float(cfg.get("max_batch_mb", 4)) * 1024 * 1024)
        # 대응(격리·프로세스 종료). 기본은 꺼짐 - 설정 파일에서 켠다.
        resp = cfg.get("response") or {}
        self.allow_isolate = bool(resp.get("isolate", False))
        self.allow_kill = bool(resp.get("kill", False))
        self.isolate_dns = bool(resp.get("isolate_allow_dns", True))
        self.response_dryrun = bool(resp.get("dryrun", self.fw.name == "dryrun"))
        try:
            self.isolate_extra = parse_allow(resp.get("isolate_allow") or [])
        except ValueError as e:
            raise SystemExit("response.isolate_allow 형식 오류: %s" % e)
        # 풀(pull) 모드: 서버가 이 에이전트에 접속해 로그를 가져감
        self.mode = str(cfg.get("mode") or "push").lower()
        if self.mode not in ("push", "pull"):
            raise SystemExit('mode 는 "push" 또는 "pull" 이어야 합니다')
        self.listen = cfg.get("listen") or {}
        self._pull_lock = threading.Lock()
        self._pull_nonces = {}
        self._pull_pending = None
        self.pull_allow = []
        if self.mode == "pull":
            try:
                self.pull_allow = parse_allow(self.listen.get("allow_from") or []) or \
                    [ipaddress.ip_network(ip) for ip in self._server_ips()]
            except ValueError as e:
                raise SystemExit("listen.allow_from 형식 오류: %s" % e)
            if not self.pull_allow:
                raise SystemExit("pull 모드: 서버 주소를 확인할 수 없습니다. listen.allow_from 에 서버 IP 를 넣으세요")

    def _server_ips(self) -> list:
        out = []
        try:
            for info in socket.getaddrinfo(urlparse(self.base).hostname, None):
                ip = info[4][0].split("%")[0]
                if ip not in out:
                    out.append(ip)
        except (OSError, UnicodeError):
            pass
        return out

    def _self_addresses(self) -> list:
        """이 서버 자신과 SelS 서버 주소는 절대 차단하지 않는다(통신 단절 방지)."""
        out = []
        soc = urlparse(self.base).hostname
        for host in (soc, socket.gethostname()):
            try:
                for info in socket.getaddrinfo(host, None):
                    out.append(info[4][0].split("%")[0])
                if host == soc:
                    self._soc_resolved = True
            except (OSError, UnicodeError) as e:
                if host == soc:
                    log.warning("SelS 서버 주소(%s)를 아직 알 수 없습니다: %s (차단 명령 전에 다시 확인합니다)", soc, e)
        return out

    def _refresh_protected(self) -> bool:
        """시작할 때 DNS 가 안 돼 서버 주소를 못 알아냈으면 다시 알아낸다. 그래도 모르면 False."""
        if self._soc_resolved:
            return True
        self.protected = parse_networks(self._whitelist + self._self_addresses())
        return self._soc_resolved

    # -------------------------------------------------------- HTTP
    @property
    def agent_id(self):
        return self.state.get("agent_id") or self.cfg.get("agent_id")

    @property
    def secret(self):
        return self.state.get("secret") or self.cfg.get("secret")

    def now(self) -> float:
        """차단·격리 만료에 쓰는 시각 (보정은 ±CLOCK_SKEW 를 넘지 않는다)."""
        return time.time() + self.clock_offset

    def set_clock_offset(self, offset: float) -> bool:
        """서명으로 확인된 서버 시각과의 차이를 반영한다. ±CLOCK_SKEW 를 넘으면 받지 않는다."""
        try:
            offset = float(offset)
        except (TypeError, ValueError):
            return False
        if not abs(offset) <= CLOCK_SKEW:  # NaN 도 여기서 걸러진다
            return False
        self.clock_offset = offset
        self._sign_offset = None
        return True

    def _sign_now(self) -> float:
        """요청 서명·명령 유효 기간 확인에 쓰는 시각."""
        return time.time() + (self.clock_offset if self._sign_offset is None else self._sign_offset)

    def _arm(self, key: str, expires, seconds: float):
        """만료 기한을 단조 시계로 잡아 둔다. 시스템 시각이나 보정값이 바뀌어도 기간이 줄지 않는다."""
        if expires:
            self._deadlines[key] = (expires, time.monotonic() + max(0.0, float(seconds)))
        else:
            self._deadlines.pop(key, None)

    def _expired(self, key: str, expires) -> bool:
        """상태에 적힌 만료 시각(expires)이 지났는가. 실행 중에는 단조 시계 기한으로 판단한다.

        재시작 뒤처럼 기한이 없거나 적힌 만료 시각이 바뀌었으면, 남은 시간을 now() 로 한 번 계산해 기한을 다시 잡는다.
        """
        if not expires:
            return False
        d = self._deadlines.get(key)
        if d is None or d[0] != expires:
            d = (expires, time.monotonic() + (float(expires) - self.now()))
            self._deadlines[key] = d
        return time.monotonic() >= d[1]

    def request(self, method: str, path: str, body: bytes = b"", gz: bool = False, signed: bool = True,
                timeout: float = 30, _retry: bool = True) -> tuple:
        """반환 (HTTP 상태, JSON dict). 네트워크 오류는 상태 0."""
        headers = {"Content-Type": "application/json", "User-Agent": "SelS-Agent/" + VERSION}
        if gz:
            headers["Content-Encoding"] = "gzip"
        if signed:
            ts, nonce = int(self._sign_now()), uuid.uuid4().hex
            headers.update({"X-Agent-Id": self.agent_id, "X-Timestamp": str(ts), "X-Nonce": nonce,
                            "X-Signature": sign_request(self.secret, method, path, ts, nonce, body)})
        req = urlrequest.Request(self.base + path, data=body if method != "GET" else None,
                                 headers=headers, method=method)
        try:
            with urlrequest.urlopen(req, timeout=timeout, context=self.ctx) as r:
                status, raw = r.status, r.read()
        except urlerror.HTTPError as e:
            status, raw = e.code, e.read()
        except (urlerror.URLError, OSError, ssl.SSLError) as e:
            log.warning("서버 연결 실패 %s: %s", path, getattr(e, "reason", e))
            return 0, {}
        try:
            data = json.loads(raw.decode("utf-8", "replace")) if raw else {}
            if not isinstance(data, dict):
                data = {}
        except ValueError:
            data = {}
        if status == 401 and data.get("error") == "bad_timestamp" and _retry and "server_time" in data:
            # 이 응답은 서명이 없다(누구나 흉내 낼 수 있다). 요청 서명에 넣는 시각만 맞추고,
            # 차단·격리 만료에 쓰는 시계(clock_offset)는 건드리지 않는다.
            try:
                off = float(data["server_time"]) - time.time()
            except (TypeError, ValueError):
                off = None
            if off is not None and abs(off) < 10 * 365 * 86400:
                self._sign_offset = off
                log.warning("서버와 시계 차이 %.0f초: 요청 서명 시각만 맞춥니다 (차단·격리 만료에는 반영하지 않음). "
                            "NTP 동기화를 권장합니다", off)
                return self.request(method, path, body, gz, signed, timeout, _retry=False)
        if status in (401, 403):
            log.error("서버가 인증을 거부했습니다(%s): %s", status, data.get("detail"))
        return status, data

    # -------------------------------------------------------- 등록
    def enroll(self) -> bool:
        if self.agent_id and self.secret:
            return True
        token = self.cfg.get("enroll_token")
        if not token:
            raise SystemExit("등록 정보가 없습니다. 설정 파일에 enroll_token 을 넣으세요 (관리 화면에서 발급).")
        body = json.dumps({"enroll_token": token, "hostname": self.hostname, "os": platform.platform(),
                           "version": VERSION}).encode()
        status, data = self.request("POST", API + "/enroll", body, signed=False)
        if status == 200 and data.get("agent_id") and data.get("secret"):
            self.state.update(agent_id=data["agent_id"], secret=data["secret"], enrolled=int(time.time()),
                              server_url=self.base)
            log.warning("서버 등록 완료: agent_id=%s (설정 파일의 enroll_token 은 이제 지워도 됩니다)", data["agent_id"])
            if os.name == "nt":
                log.warning("Windows: 상태 파일 %s 에는 비밀키가 있습니다. 관리자/SYSTEM 만 읽을 수 있게 "
                            "폴더 권한을 제한하세요 (README 참고)", self.state.path)
            return True
        if status == 0:
            return False
        raise SystemExit("등록 실패(%s): %s" % (status, data.get("detail") or data))

    # -------------------------------------------------------- 전송
    def send_body(self, body: bytes) -> str:
        """'ok' | 'retry' | 'drop'"""
        status, data = self.request("POST", API + "/ingest", body, gz=True)
        if status == 200:
            if data.get("rejected"):
                log.warning("서버가 이벤트 %s건을 거부했습니다(형식/길이 제한)", data["rejected"])
            return "ok"
        if status in (0, 401, 403, 408, 429) or status >= 500:
            return "retry"
        log.error("서버가 배치를 거부(%s: %s) - 이 배치는 버립니다", status, data.get("detail"))
        return "drop"

    def flush_spool(self) -> bool:
        """스풀을 오래된 순서로 전송. 모두 비우면 True."""
        for path in spool_files(self.spool_dir):
            try:
                body = spool_read(path)
            except OSError:
                continue
            r = self.send_body(body)
            if r == "retry":
                return False
            self.stats["sent" if r == "ok" else "dropped"] += 1
            try:
                os.remove(path)
            except OSError:
                pass
        return True

    def deliver(self, body: bytes):
        now = time.time()
        if now < self._next_try:
            spool_write(self.spool_dir, body, self.spool_max)
            return
        ok = self.flush_spool()
        r = self.send_body(body) if ok else "retry"
        if r == "retry":
            spool_write(self.spool_dir, body, self.spool_max)
            self._fail += 1
            self._next_try = now + min(300, 5 * 2 ** min(self._fail, 6))
            log.warning("전송 실패 - 디스크 스풀에 저장 (%.1f MB), %.0f초 뒤 재시도",
                        spool_size(self.spool_dir) / 1048576, self._next_try - now)
        else:
            self._fail, self._next_try = 0, 0.0
            self.stats["sent" if r == "ok" else "dropped"] += 1

    def commit(self, checkpoints: dict):
        if not checkpoints:
            return
        with self.state.lock:
            self.state.data["checkpoints"].update(checkpoints)
            self.state.save()

    def sender_loop(self):
        while True:
            batch, cps, size = [], {}, 0
            deadline = time.time() + self.send_interval
            # 건수뿐 아니라 크기로도 끊는다. 긴 줄로 배치를 부풀려 서버의 크기 제한(413)에 걸리게 하면
            # 그 배치가 통째로 버려져 공격 줄까지 관제에서 빠질 수 있었다.
            while len(batch) < self.max_batch and size < self.max_batch_bytes:
                try:
                    ev, cp = self.sink.q.get(timeout=max(0.05, deadline - time.time()))
                except queue.Empty:
                    break
                if ev is not None:
                    batch.append(ev)
                    size += _event_size(ev)
                if cp:
                    cps[cp[0]] = cp[1]
                if time.time() >= deadline:
                    break
            try:
                if batch:
                    body = gzip.compress(json.dumps({"events": batch, "agent_ts": int(self.now())},
                                                    ensure_ascii=False).encode("utf-8"))
                    self.deliver(body)
                elif time.time() >= self._next_try and spool_files(self.spool_dir):
                    if not self.flush_spool():
                        self._fail += 1
                        self._next_try = time.time() + min(300, 5 * 2 ** min(self._fail, 6))
                    else:
                        self._fail = 0
                self.commit(cps)  # 전송 또는 스풀 저장이 끝난 뒤에만 수집 위치를 저장
            except Exception as e:  # noqa: BLE001
                log.exception("전송 루프 오류: %s", e)
                time.sleep(1)

    # -------------------------------------------------------- 상태 보고 / 명령
    def status_info(self) -> dict:
        iso = self.state.get("isolation") or {}
        info = {"hostname": self.hostname, "os": platform.platform(), "version": VERSION,
                "uptime": _uptime(), "python": platform.python_version(),
                "spool_bytes": spool_size(self.spool_dir), "queue": self.sink.q.qsize(),
                "sources": [s.name for s in self.sources], "ips_backend":
                self.fw.name if self.ips_enabled else "off",
                "blocks": len(self.state.get("blocks") or {}), "mode": self.mode,
                "isolated": bool(iso), "isolation_expires": iso.get("expires"),
                "response": {"isolate": self.allow_isolate, "kill": self.allow_kill}, **self.stats}
        if iso:
            # 격리 규칙의 상태: 뒤에서 아직 넣고 있는 규칙 수, 넣지 못한 수, 사라져서 다시 건 횟수와 시각, 문제 내용
            info.update({"isolation_pending": int(self._iso_soft.get("pending") or 0),
                         "isolation_soft_failed": int(self._iso_soft.get("failed") or 0),
                         "isolation_reapplied": int(iso.get("reapplied") or 0),
                         "isolation_reapplied_at": iso.get("reapplied_at"),
                         "isolation_problem": self._iso_problem[:200]})
        return info

    def heartbeat(self):
        self.request("POST", API + "/heartbeat", json.dumps(self.status_info()).encode())

    def execute_command(self, cmd: dict, peer=None) -> tuple:
        """서명 검증을 통과한 명령 실행. peer: 풀 모드에서 접속한 서버 주소(격리 중에도 허용)."""
        t = cmd.get("type")
        if t == "isolate_host":
            return self.isolate(cmd.get("minutes"), cmd.get("allow") or [], peer, str(cmd.get("reason") or ""))
        if t == "unisolate_host":
            return self.unisolate(str(cmd.get("reason") or ""))
        if t == "kill_process":
            return self.kill(cmd.get("pid"), cmd.get("image"))
        if not self.ips_enabled:
            return False, "이 에이전트는 IPS 가 꺼져 있습니다 (ips.enabled=false)"
        blocks = self.state.get("blocks")
        if cmd["type"] == "block_ip":
            # 서버 주소를 모르는 채로 차단하면 관제 서버와의 통신을 스스로 끊을 수 있다
            if not self._refresh_protected():
                return False, "거부: SelS 서버 주소를 확인할 수 없어 차단하지 않습니다 (DNS 확인 필요)"
            try:
                ip = validate_target_ip(cmd.get("ip"), self.protected)
            except ValueError as e:
                return False, "거부: %s" % e
            try:
                minutes = max(0, min(int(cmd.get("minutes") or 0), MAX_MINUTES))
            except (TypeError, ValueError):
                return False, "거부: minutes 형식 오류"
            expires = int(self.now() + minutes * 60) if minutes else 0
            known = ip in blocks
            # 나가는 연결도 막을지: 이 에이전트 설정(ips.block_outbound) 또는 서버 명령의 outbound
            outbound = self.block_outbound or cmd.get("outbound") is True
            # 목록에 있어도 방화벽에 다시 적용한다. 재부팅으로 규칙이 사라졌을 수 있다 (있으면 그대로 둠).
            ok, msg = self.fw.apply(ip, True, outbound)
            if ok:
                with self.state.lock:
                    blocks[ip] = expires
                    outs = self.state.data.setdefault("blocks_out", {})
                    if outbound:
                        outs[ip] = 1
                    self.state.save()
                self._arm("ip:" + ip, expires, minutes * 60)
                self._unblock_retry.pop(ip, None)
                if known:
                    msg = "이미 차단 중 - 만료 시간 갱신 (%s)" % msg
            return ok, msg
        if cmd["type"] == "unblock_ip":
            # 해제는 형식만 본다. 차단한 뒤 보호 목록에 넣은 주소도 풀 수 있어야 한다.
            try:
                ip = validate_target_ip(cmd.get("ip"), [])
            except ValueError as e:
                return False, "거부: %s" % e
            ok, msg = self.fw.apply(ip, False)
            if ok:  # 방화벽에서 못 지웠으면 목록에 남겨 만료 처리 때 다시 시도한다
                with self.state.lock:
                    blocks.pop(ip, None)
                    self.state.data.setdefault("blocks_out", {}).pop(ip, None)
                    self.state.save()
                self._deadlines.pop("ip:" + ip, None)
                self._unblock_retry.pop(ip, None)
            return ok, msg
        return False, "지원하지 않는 명령"

    def restore_blocks(self):
        """시작할 때: 재부팅으로 사라진 차단 규칙(nftables/iptables 는 저장되지 않음)을 다시 건다."""
        if not self.ips_enabled:
            return
        blocks = self.state.get("blocks") or {}
        outs = self.state.get("blocks_out") or {}
        now, n, bad = self.now(), 0, 0
        for ip, exp in list(blocks.items()):
            if exp and exp < now:
                continue  # 만료된 것은 expire_blocks 가 정리
            try:
                ip = validate_target_ip(ip, self.protected)
            except ValueError:
                continue
            ok, msg = self.fw.apply(ip, True, self.block_outbound or ip in outs)
            n, bad = n + int(ok), bad + int(not ok)
            if not ok:
                log.warning("차단 규칙 복구 실패 %s -> %s", ip, msg)
        if n or bad:
            log.warning("차단 규칙 복구 %d건 (실패 %d건)", n, bad)

    def poll_commands(self):
        status, data = self.request("GET", API + "/commands")
        if status != 200:
            return
        self.handle_commands(data.get("commands") or [], self.report)

    def handle_commands(self, items, report, peer=None):
        """명령 목록 검증 -> 실행 -> report(id, ok, msg)."""
        seen = self.state.get("seen_cmds")
        results = self.state.get("cmd_results")
        now = self._sign_now()
        for k in [k for k, exp in seen.items() if exp < now - CLOCK_SKEW]:
            seen.pop(k, None)
            results.pop(k, None)
        for item in items if isinstance(items, list) else []:
            ok, reason, cmd = verify_command(self.secret, item, self.agent_id, now, seen)
            if not ok:
                if reason.startswith("이미 처리"):
                    # 실행은 했는데 결과 보고가 서버에 닿지 않았던 명령: 저장해 둔 결과를 다시 보낸다
                    prev = results.get(str(cmd["id"]))
                    if prev:
                        self._deliver(report, cmd["id"], bool(prev[0]), str(prev[1]))
                    continue
                log.error("서버 명령 거부: %s %s", reason, canonical_json(cmd)[:300] if cmd else "")
                if cmd and isinstance(cmd.get("id"), int) and reason.startswith(("만료", "형식", "지원")):
                    report(cmd["id"], False, "에이전트 거부: " + reason)
                continue
            # 이미 실행한 것보다 번호가 낮은 명령은 받지 않는다. 처리 기록(seen)이 정리된 뒤에
            # 예전 명령을 다시 보내는 재전송을 막는다 (시계를 속여도 통하지 않음).
            if int(cmd["id"]) <= int(self.state.get("last_cmd_id") or 0):
                log.error("서버 명령 거부: 이미 지나간 번호의 명령(재전송 의심) #%s", cmd["id"])
                continue
            with self.state.lock:  # 실행 전에 기록 -> 재시작해도 같은 명령을 두 번 실행하지 않음
                seen[str(cmd["id"])] = int(cmd["expires"])
                self.state.data["last_cmd_id"] = int(cmd["id"])
                self.state.save()
            try:
                res, msg = self.execute_command(cmd, peer)
            except Exception as e:  # noqa: BLE001
                res, msg = False, "실행 오류: %s" % e
            log.warning("서버 명령 #%s %s %s -> %s %s", cmd["id"], cmd["type"],
                        cmd.get("ip") or cmd.get("pid") or cmd.get("image") or "", "성공" if res else "실패", msg)
            with self.state.lock:  # 결과 보고가 서버에 닿지 않으면 다음에 다시 보낼 수 있게 남겨 둔다
                results[str(cmd["id"])] = [bool(res), str(msg)[:500]]
                self.state.save()
            self._deliver(report, cmd["id"], res, msg)

    def _deliver(self, report, cmd_id, ok, msg):
        """결과를 보고하고, 전달됐으면 저장해 둔 결과를 지운다.

        report 가 False 를 돌려주면(서버에 닿지 않음) 남겨 두었다가 같은 명령이 다시 왔을 때 한 번 더 보낸다.
        """
        try:
            sent = report(cmd_id, ok, msg)
        except Exception as e:  # noqa: BLE001
            log.warning("명령 결과 보고 실패 #%s: %s", cmd_id, e)
            return
        if sent is False:
            return
        with self.state.lock:
            if self.state.get("cmd_results").pop(str(cmd_id), None) is not None:
                self.state.save()

    def report(self, cmd_id: int, ok: bool, msg: str) -> bool:
        body = json.dumps({"ok": bool(ok), "message": str(msg)[:500]}).encode()
        status, _ = self.request("POST", "%s/commands/%d/result" % (API, int(cmd_id)), body)
        if status in (200, 404, 409):  # 서버가 받았거나 더 받을 필요가 없음 → 다시 보내지 않는다
            with self.state.lock:
                if self.state.get("cmd_results").pop(str(cmd_id), None) is not None:
                    self.state.save()
            return True
        return False

    # -------------------------------------------------------- 격리 / 프로세스 종료
    def _server_port(self) -> int:
        u = urlparse(self.base)
        return u.port or (443 if u.scheme == "https" else 80)

    def isolation_allowed(self, cmd_allow=(), peer=None) -> tuple:
        """격리 중 허용할 통신. 반환 (모든 포트를 여는 대역, 포트를 제한해 여는 목록, 화면·기록용 대역 목록).

        SOC 서버는 실제 포트로만, DNS 서버는 53번으로만 연다 (isolation_plan 참고).
        """
        server = self._server_ips() + ([peer] if peer else [])
        extra = list(self.isolate_extra) + parse_allow(cmd_allow, 16, 48)  # 서버가 보낸 예외는 좁은 대역만
        dns = dns_servers() if self.isolate_dns else []
        listen_port = (getattr(self, "_listen_port", 0) or int(self.listen.get("port") or 8788)) \
            if self.mode == "pull" else None
        # Windows 는 주소 전체를 막는 규칙을 쓰므로, 주소 갱신이 끊기지 않게 DHCP 서버 주소를 알아 둔다
        dhcp = dhcp_servers() if self.fw.name == "windows" else []
        open_nets, scoped = isolation_plan(server, self._server_port(), extra, dns, listen_port, dhcp)
        shown = isolation_networks(server, extra + [ipaddress.ip_network(ip) for ip in dns])
        return open_nets, scoped, shown

    @staticmethod
    def _run_all(argvs, ignore_errors: bool = False, soft=None, failed=None, deadline=None) -> tuple:
        """명령을 차례로 실행한다. soft(argv) 가 참인 명령은 실패해도 멈추지 않고 failed 목록에 담는다.
        deadline(time.monotonic() 기준)을 주면 그 시각을 넘겨서는 명령을 시작하지 않고 실패로 돌려준다.
        명령 하나의 제한 시간도 남은 시간으로 줄인다."""
        for argv in argvs:
            is_soft = bool(soft and soft(argv))
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False, "시간 한도를 넘겨 중단 (%s 앞에서)" % " ".join(argv[:4])
                _run_limit.seconds = max(1.0, left)
            try:
                p = _run_argv(argv)
            except Exception as e:  # noqa: BLE001
                if ignore_errors:
                    continue
                if is_soft:
                    if failed is not None:
                        failed.append(argv)
                    continue
                return False, "%s 실행 오류 %s" % (argv[0], e)
            finally:
                _run_limit.seconds = None
            if p.returncode != 0 and not ignore_errors:
                if is_soft:
                    if failed is not None:
                        failed.append(argv)
                    continue
                return False, "%s 실패(코드 %s) %s" % (" ".join(argv[:4]), p.returncode, _out(p)[:200])
        return True, ""

    def _stop_soft(self):
        """뒤에서 도는 규칙 추가를 멈추게 한다. 이 뒤에 _iso_lock 을 잡으면 그 스레드는 더는 규칙을 넣지 못한다."""
        cancel = self._iso_cancel
        if cancel is not None:
            cancel.set()

    def _soft_worker(self, argvs, cancel, deadline: float, soft: dict, run):
        """(Windows) 프로토콜 번호별·ICMPv6 종류별 차단 규칙을 하나씩 넣는다. 명령마다 _iso_lock 을 잡고 멈춤 신호를
        먼저 본다. 격리 해제는 신호를 켠 뒤 같은 잠금을 잡고 규칙을 지우므로, 해제 뒤에 규칙이 남는 일이 없다."""
        failed, late = [], 0
        for i, argv in enumerate(argvs):
            with self._iso_lock:
                if cancel.is_set():
                    return
                left = deadline - time.monotonic()
                if left <= 0:
                    late = len(argvs) - i
                    break
                _run_limit.seconds = max(1.0, left)
                try:
                    bad = run(argv).returncode != 0
                except Exception:  # noqa: BLE001
                    bad = True
                finally:
                    _run_limit.seconds = None
                if bad:
                    failed.append(argv)
                soft["pending"], soft["failed"] = len(argvs) - i - 1, len(failed)
        with self._iso_lock:
            if cancel.is_set():
                return
            soft["pending"], soft["failed"] = 0, len(failed) + late
        if late:
            log.warning("격리: 시간 한도(%d초)를 넘겨 프로토콜별 차단 규칙 %d건은 넣지 못했습니다 "
                        "(주소·TCP·UDP 차단은 걸려 있음)", int(ISOLATE_SOFT_SECONDS), late)
        if failed:
            log.warning("격리: 프로토콜별 차단 규칙 %d건을 넣지 못했습니다 (주소·TCP·UDP 차단은 걸려 있음). 예: %s",
                        len(failed), " ".join(failed[0][5:]))
        if not (late or failed):
            log.info("격리: 프로토콜별 차단 규칙 %d건을 모두 넣었습니다", len(argvs))

    def _apply_isolation(self, backend: str, nets, scoped=()) -> tuple:
        """격리 규칙을 건다. 반환 (ok, 메시지). 성공했는데 메시지가 있으면 덧붙일 알림이다.

        꼭 필요한 규칙은 여기서 바로 걸고 결과를 돌려준다 (전체 ISOLATE_HARD_SECONDS 초 안에, 넘기면 실패로 되돌림).
        Windows 의 프로토콜 번호별·ICMPv6 종류별 규칙(isolate_soft)은 100개 남짓이라 뒤에서 이어서 넣는다.
        다 기다리면 명령 처리가 몇 분 막혀 상태 보고·만료 처리가 밀리고, 풀 모드에서는 서버의 대기 시간이 끝난다.
        """
        if backend == "dryrun":
            return True, ""
        self._stop_soft()
        with self._iso_lock:
            self._iso_soft = {"pending": 0, "failed": 0}
            deadline = time.monotonic() + ISOLATE_HARD_SECONDS
            soft, parents, note = None, None, ""
            if backend == "iptables":
                parents = {tool: ipt_fwd_parent(tool) for tool in ("iptables", "ip6tables")}
                if not ipv6_in_use():
                    # IPv6 가 없는 서버에서는 ip6tables 가 실패한다. IPv6 통신 자체가 없으므로 격리를 포기하지 않는다.
                    # IPv6 가 쓰이는 서버에서는 ip6tables 실패를 그대로 실패로 본다 (IPv6 로 새는 격리가 되므로).
                    soft = lambda a: a[0] == "ip6tables"  # noqa: E731
            argvs, later = build_isolate_argv(backend, nets, scoped, parents), []
            if backend == "windows":
                later = [a for a in argvs if isolate_soft(a)]
                argvs = [a for a in argvs if not isolate_soft(a)]
            failed = []
            self._run_all(isolate_cleanup_argv(backend), ignore_errors=True)
            ok, msg = self._run_all(argvs, soft=soft, failed=failed, deadline=deadline)
            if not ok:
                self._run_all(isolate_cleanup_argv(backend), ignore_errors=True)  # 반쯤 걸린 격리는 되돌린다
                return ok, msg
            if failed and backend == "iptables":
                note = "이 서버는 IPv6 를 쓰지 않아 ip6tables 규칙은 건너뜀"
                log.warning("격리: IPv6 가 꺼져 있어 ip6tables 규칙 %d건은 건너뛰었습니다", len(failed))
            if later:
                note = "프로토콜별 추가 차단 규칙 %d건은 이어서 넣는 중" % len(later)
                self._iso_soft = prog = {"pending": len(later), "failed": 0}
                self._iso_cancel = cancel = threading.Event()
                self._iso_thread = threading.Thread(
                    # 실행 함수는 지금 것을 넘긴다 (바로 건 규칙과 같은 실행기로 이어서 넣는다)
                    target=self._soft_worker,
                    args=(later, cancel, time.monotonic() + ISOLATE_SOFT_SECONDS, prog, _run_argv),
                    name="isolate-rules", daemon=True)
                self._iso_thread.start()
            return True, note

    def _iso_plan(self, iso: dict) -> tuple:
        """상태 파일에 저장한 격리 내용 -> (모든 포트를 여는 대역, 포트를 제한해 여는 목록)."""
        if "scoped" in iso:
            return parse_allow(iso.get("open") or []), parse_scoped(iso.get("scoped"))
        # 예전 버전이 저장한 상태: 대역만 있다 (그 격리가 끝날 때까지는 예전처럼 모든 포트)
        return parse_allow(iso.get("allow") or []), []

    def _isolation_intact(self, backend: str, nets, scoped) -> tuple:
        """걸어 둔 격리가 방화벽에 그대로 있는가. 반환 (True|False|None, 이유). 조회만 한다. 알 수 없으면 None."""
        try:
            if backend == "nft":
                p = _run_argv(isolate_check_argv("nft")[0])
                if p.returncode != 0:
                    return False, "격리 테이블 없음"
                if not nft_isolation_intact((p.stdout or b"").decode("utf-8", "replace")):
                    return False, "격리 테이블의 체인 또는 차단 규칙 없음"
                return True, ""
            if backend == "iptables":
                # 전달 경로 점프는 '지금' 걸려 있어야 할 체인에서 본다 (나중에 Docker 가 떠서 DOCKER-USER 가 생긴 경우 포함)
                parents = {tool: ipt_fwd_parent(tool) for tool in ("iptables", "ip6tables")}
                for argv in isolate_check_argv("iptables", parents, ipv6_in_use()):
                    if _run_argv(argv).returncode != 0:
                        return False, "%s %s 없음" % (argv[0], " ".join(argv[3:]))
                return True, ""
            if backend == "windows":
                hard = [a for a in build_isolate_argv("windows", nets, scoped) if not isolate_soft(a)]
                for argv in isolate_check_argv("windows"):
                    name = argv[-1][5:]
                    p = _run_argv(argv)
                    if p.returncode != 0:
                        return False, "규칙 %s 없음" % name
                    # 같은 이름의 규칙이 여럿이다. 출력에 이름이 규칙마다 한 번씩 나오므로 그 수를 센다.
                    # 뒤에서 넣는 규칙은 아직 없을 수 있어, 바로 건 규칙 수보다 적을 때만 사라진 것으로 본다.
                    have = (p.stdout or b"").count(name.encode("ascii"))
                    want = sum(1 for a in hard if a[5] == "name=" + name)
                    if have < want:
                        return False, "규칙 %s 가 %d개뿐 (있어야 할 수 %d개 이상)" % (name, have, want)
                return True, ""
        except Exception as e:  # noqa: BLE001
            return None, "확인 오류 %s" % e
        return None, ""

    def verify_isolation(self):
        """주기 점검: 격리 중인데 방화벽에서 격리 규칙이 사라졌으면(nft flush ruleset, iptables 체인 삭제,
        Windows 규칙 삭제 등) 다시 건다. 반환: True 그대로 있음 / False 사라져서 다시 걸었거나 걸지 못함 / None 볼 것 없음."""
        iso = self.state.get("isolation") or {}
        backend = iso.get("backend") or self.fw.name
        if not iso or backend == "dryrun":
            return None
        if not self._iso_lock.acquire(blocking=False):
            return None  # 격리를 걸거나 푸는 중: 다음 점검 때 본다
        try:
            try:
                nets, scoped = self._iso_plan(iso)
            except (ValueError, TypeError) as e:
                log.warning("격리 점검: 저장된 격리 내용을 읽을 수 없습니다: %s", e)
                return None
            ok, why = self._isolation_intact(backend, nets, scoped)
            if ok is not False:
                if ok:
                    self._iso_problem = ""
                return ok
            log.warning("격리 중인데 방화벽에서 격리 규칙이 사라졌습니다 (%s). 다시 겁니다", why)
            ok2, msg = self._apply_isolation(backend, nets, scoped)
            if not ok2:
                self._iso_problem = "격리 규칙이 사라졌는데 다시 걸지 못함: %s" % msg
                log.error("격리 규칙을 다시 걸지 못했습니다. 이 서버는 지금 격리되어 있지 않습니다: %s", msg)
                return False
            self._iso_problem = ""
            with self.state.lock:
                cur = self.state.data.get("isolation")
                if cur is not None:
                    cur["reapplied"] = int(cur.get("reapplied") or 0) + 1
                    cur["reapplied_at"] = int(self.now())
                    self.state.save()
            log.warning("격리 규칙을 다시 걸었습니다 (%s)%s", backend, " - " + msg if msg else "")
            return False
        finally:
            self._iso_lock.release()

    def isolate(self, minutes=None, cmd_allow=(), peer=None, reason: str = "") -> tuple:
        if not self.allow_isolate:
            return False, "이 에이전트는 격리 기능이 꺼져 있습니다 (response.isolate=false)"
        try:
            minutes = int(minutes) if minutes not in (None, "") else DEFAULT_ISOLATE_MINUTES
        except (TypeError, ValueError):
            return False, "거부: minutes 형식 오류"
        minutes = max(1, min(minutes or DEFAULT_ISOLATE_MINUTES, MAX_ISOLATE_MINUTES))  # 무기한 격리는 없음
        try:
            nets, scoped, shown = self.isolation_allowed(cmd_allow, peer)
        except ValueError as e:
            return False, "거부: %s" % e
        backend = self.fw.name
        self._stop_soft()
        with self._iso_lock:
            ok, msg = self._apply_isolation(backend, nets, scoped)
            if not ok:
                return False, "%s: 격리 실패 - %s (root/관리자 권한 확인)" % (backend, msg)
            allow = [str(n) for n in shown]
            expires = int(self.now() + minutes * 60)
            with self.state.lock:
                # allow: 화면·기록용(대역만). open/scoped: 재부팅 뒤 같은 규칙을 다시 걸 때 쓰는 실제 허용 내용.
                self.state.data["isolation"] = {"since": int(self.now()), "expires": expires,
                                                "backend": backend, "allow": allow, "reason": reason[:200],
                                                "open": [str(n) for n in nets],
                                                "scoped": [[str(n), pr, po, sd] for n, pr, po, sd in scoped]}
                self.state.save()
            self._iso_problem = ""
            self._arm("iso", expires, minutes * 60)
            self._next_iso_verify = time.monotonic() + ISOLATE_VERIFY_EVERY
        desc = [str(n) for n in nets] + ["%s %s/%d%s" % (n, pr, po, {"local": "(수신)", "dhcp": "(DHCP)"}.get(sd, ""))
                                         for n, pr, po, sd in scoped]
        return True, "%s%s: 격리 시작 %d분 (허용 주소: %s)%s" % (
            "[dryrun] " if backend == "dryrun" else "", backend, minutes, ", ".join(desc), " - " + msg if msg else "")

    def unisolate(self, why: str = "") -> tuple:
        iso = self.state.get("isolation") or {}
        backend = iso.get("backend") or self.fw.name
        # 뒤에서 규칙을 넣고 있으면 먼저 멈추게 하고, 넣던 명령 하나가 끝나기를 기다린 뒤(잠금) 지운다.
        # 순서가 바뀌면 지운 뒤에 들어간 규칙이 남아 격리가 풀리지 않는다.
        self._stop_soft()
        with self._iso_lock:
            if backend != "dryrun":
                self._run_all(isolate_cleanup_argv(backend), ignore_errors=True)  # 규칙이 없을 때 나는 오류는 무시
            with self.state.lock:
                self.state.data.pop("isolation", None)
                self.state.save()
            self._iso_soft = {"pending": 0, "failed": 0}
            self._iso_problem = ""
            self._deadlines.pop("iso", None)
        return True, "%s: 격리 해제%s" % (backend, " (%s)" % why if why else "")

    def restore_isolation(self):
        """재부팅 등으로 방화벽 규칙이 사라졌어도 격리 기간이 남았으면 다시 건다."""
        iso = self.state.get("isolation") or {}
        if not iso:
            return
        if iso.get("expires", 0) < self.now():
            log.warning("격리 기간이 지나 해제합니다 -> %s", self.unisolate("기간 만료")[1])
            return
        try:
            nets, scoped = self._iso_plan(iso)
            ok, msg = self._apply_isolation(iso.get("backend") or self.fw.name, nets, scoped)
        except (ValueError, TypeError) as e:
            ok, msg = False, str(e)
        log.warning("격리 상태 복원 %s %s", "성공" if ok else "실패", msg)

    def kill(self, pid=None, image=None) -> tuple:
        if not self.allow_kill:
            return False, "이 에이전트는 프로세스 종료 기능이 꺼져 있습니다 (response.kill=false)"
        try:
            if image not in (None, ""):
                image = validate_image_path(image)
            else:
                image = None
            if pid not in (None, ""):
                if not isinstance(pid, int) or isinstance(pid, bool):
                    raise ValueError("PID 형식 오류")
                check_kill_target(pid, "", "x", (os.getpid(), os.getppid()))  # 번호만으로 먼저 거름
                info = proc_info(pid)
                if not info:
                    return False, "PID %s 프로세스가 없습니다" % pid
                if image and not _same_path(info["exe"].replace(" (deleted)", ""), image):
                    raise ValueError("PID %s 의 실행 파일(%s)이 지정한 경로와 다릅니다" % (pid, info["exe"]))
                targets = [info]
            elif image:
                targets = find_processes_by_image(image)
                if not targets:
                    return False, "실행 중인 %s 프로세스가 없습니다" % image
            else:
                raise ValueError("pid 또는 image 가 필요합니다")
            for t in targets:  # 하나라도 보호 대상이면 아무것도 죽이지 않는다
                check_kill_target(t["pid"], t["name"], t["exe"], (os.getpid(), os.getppid()))
        except ValueError as e:
            return False, "거부: %s" % e
        osk = "windows" if os.name == "nt" else "posix"
        done, failed = [], []
        for t in targets:
            label = "%s(%s)" % (t["pid"], t["name"] or os.path.basename(t["exe"]))
            if self.response_dryrun:
                done.append(label)
                continue
            p = _run_argv(build_kill_argv(osk, t["pid"]))
            (done if p.returncode == 0 else failed).append(label if p.returncode == 0 else
                                                           "%s: %s" % (label, _out(p)[:120]))
        pre = "[dryrun] " if self.response_dryrun else ""
        if failed:
            return False, "%s종료 실패 %s / 성공 %s" % (pre, "; ".join(failed), ", ".join(done) or "-")
        return True, "%s프로세스 종료: %s" % (pre, ", ".join(done))

    def expire_blocks(self):
        # 만료는 단조 시계 기한으로 판단한다 (_expired). 서버 시각을 속이거나 시스템 시각을 앞당겨도 일찍 풀리지 않는다.
        iso = self.state.get("isolation") or {}
        if iso and (not iso.get("expires") or self._expired("iso", iso.get("expires"))):
            log.warning("격리 기간 만료 -> %s", self.unisolate("기간 만료")[1])
        elif iso and time.monotonic() >= self._next_iso_verify:
            # 격리는 시작할 때만 다시 걸었다. 실행 중에 밖에서 방화벽을 비우면 상태는 '격리 중'인데 실제로는
            # 풀려 있었다. 차단 목록이 없어도 주기적으로 확인하고, 사라졌으면 다시 건다.
            self._next_iso_verify = time.monotonic() + ISOLATE_VERIFY_EVERY
            try:
                self.verify_isolation()
            except Exception as e:  # noqa: BLE001
                log.warning("격리 점검 오류: %s", e)
        blocks = self.state.get("blocks") or {}
        if self.ips_enabled and blocks and time.monotonic() >= self._next_verify:
            # 밖에서 방화벽을 비웠을 때(nft flush ruleset, firewalld reload 등) 걸어 둔 차단을 다시 건다
            self._next_verify = time.monotonic() + BLOCK_VERIFY_EVERY
            self.fw.verify()
        for ip, exp in list(blocks.items()):
            if exp and self._expired("ip:" + ip, exp) and self._unblock_retry.get(ip, 0) <= time.monotonic():
                ok, msg = self.fw.apply(ip, False)
                log.warning("차단 기간 만료 해제 %s -> %s", ip, msg)
                if not ok:  # 못 지웠으면 목록에 남기고 5분 뒤 다시 시도 (규칙만 남고 기록이 사라지는 것을 방지)
                    self._unblock_retry[ip] = time.monotonic() + 300
                    continue
                self._unblock_retry.pop(ip, None)
                self._deadlines.pop("ip:" + ip, None)
                with self.state.lock:
                    blocks.pop(ip, None)
                    self.state.data.setdefault("blocks_out", {}).pop(ip, None)
                    self.state.save()

    # -------------------------------------------------------- 실행
    def start_sources(self):
        for s in resolve_sources(self.cfg.get("sources")):
            if not s.get("enabled", True):
                continue
            t = s.get("type")
            try:
                if t == "file":
                    th = FileSource(s["path"], s.get("kind", "auth"), self.sink, self.state,
                                    bool(s.get("from_start", False)))
                elif t == "journald":
                    th = JournaldSource(self.sink, self.state, s.get("identifiers"), s.get("units"),
                                        s.get("name", "journald"))
                elif t == "winevent":
                    th = WinEventSource(self.sink, self.state, s.get("channels"), float(s.get("interval", 10)))
                elif t == "docker":
                    th = DockerSource(self.sink, self.state)
                else:
                    log.warning("알 수 없는 소스 type: %s", t)
                    continue
                th.start()
                self.sources.append(th)
                log.info("수집기 시작: %s", th.name)
            except Exception as e:  # noqa: BLE001
                log.error("수집기 시작 실패 %s: %s", s, e)

    # -------------------------------------------------------- 풀 모드
    def _drain(self, limit: int) -> tuple:
        events, cps = [], {}
        while len(events) < limit:
            try:
                ev, cp = self.sink.q.get_nowait()
            except queue.Empty:
                break
            if ev is not None:
                events.append(ev)
            if cp:
                cps[cp[0]] = cp[1]
        return events, cps

    def pull_exchange(self, peer: str, headers, body: bytes) -> tuple:
        """서버의 풀 요청 처리. 반환 (HTTP 상태, 헤더 dict, 본문 bytes)."""
        def err(code, what):
            return code, {"Content-Type": "application/json"}, json.dumps({"ok": False, "error": what}).encode()
        try:
            addr = ipaddress.ip_address(str(peer).split("%")[0])
            addr = getattr(addr, "ipv4_mapped", None) or addr
        except ValueError:
            return err(403, "forbidden")
        if not any(addr.version == n.version and addr in n for n in self.pull_allow):
            log.warning("허용되지 않은 주소의 풀 요청 거부: %s", addr)
            return err(403, "forbidden")
        aid, ts, nonce, sig = (headers.get("X-Agent-Id"), headers.get("X-Timestamp"), headers.get("X-Nonce"),
                               headers.get("X-Signature"))
        if not (ts and nonce and sig) or aid != self.agent_id:
            return err(401, "auth")
        try:
            ts_i = int(ts)
        except ValueError:
            return err(401, "bad_timestamp")
        now = time.time()
        if abs(now - ts_i) > CLOCK_SKEW:
            return err(401, "bad_timestamp")
        if not NONCE_OK.match(nonce):
            return err(401, "bad_nonce")
        sig = str(sig).strip().lower()
        # 16진수 64자가 아닌 서명(비 ASCII 포함)은 compare_digest 가 TypeError 를 내므로 먼저 거른다
        if not SIG_OK.match(sig) or \
                not hmac.compare_digest(sign_request(self.secret, "SRV", PULL_PATH, ts_i, nonce, body), sig):
            log.warning("풀 요청 서명 불일치 from %s", addr)
            return err(401, "bad_signature")
        with self._pull_lock:
            for k in [k for k, t in self._pull_nonces.items() if t < now - 2 * CLOCK_SKEW]:
                del self._pull_nonces[k]
            if nonce in self._pull_nonces:
                return err(401, "replay")
            self._pull_nonces[nonce] = now
            try:
                req = json.loads(body or b"{}")
                if not isinstance(req, dict):
                    raise ValueError
            except ValueError:
                return err(400, "bad_json")
            st = req.get("server_time")
            if isinstance(st, (int, float)) and not isinstance(st, bool):
                self.set_clock_offset(float(st) - now)  # 서명 확인된 요청. ±CLOCK_SKEW 를 넘으면 무시
            pend = self._pull_pending
            if pend is not None and req.get("ack") == pend["id"]:
                self.commit(pend["cps"])  # 서버가 받았다고 확인한 뒤에만 수집 위치 저장
                self.stats["sent"] += 1
                self._pull_pending = pend = None
            results = []
            self.handle_commands(req.get("commands") or [],
                                 lambda cid, ok, msg: results.append({"id": cid, "ok": bool(ok), "message": str(msg)[:500]}),
                                 peer=str(addr))
            if pend is None:
                events, cps = self._drain(self.max_batch)
                pend = self._pull_pending = {"id": uuid.uuid4().hex, "events": events, "cps": cps, "results": []}
            pend["results"] += results
            payload = {"ok": True, "batch_id": pend["id"], "events": pend["events"], "results": pend["results"],
                       "heartbeat": self.status_info(), "agent_ts": int(self.now())}
        out = gzip.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        rts = int(time.time())
        return 200, {"Content-Type": "application/json", "Content-Encoding": "gzip", "X-Timestamp": str(rts),
                     "X-Signature": sign_request(self.secret, "AGT", PULL_PATH, rts, nonce, out)}, out

    def start_listener(self) -> PullServer:
        cert, key = self.listen.get("cert_file"), self.listen.get("key_file")
        if not (cert and key and os.path.isfile(cert) and os.path.isfile(key)):
            raise SystemExit("pull 모드: listen.cert_file / key_file 이 필요합니다 (tools/make_agent_cert.py 로 생성)")
        srv = PullServer(self, self.listen.get("host") or "0.0.0.0", int(self.listen.get("port") or 8788), cert, key)
        self._listen_port = srv.server_address[1]  # 격리 중에도 서버가 접속해 올 수 있게 이 포트만 연다
        threading.Thread(target=srv.serve_forever, name="pull-listener", daemon=True).start()
        log.warning("풀 모드 수신 대기 %s:%s  인증서 지문(서버 관리 화면에 입력): %s",
                    self.listen.get("host") or "0.0.0.0", srv.server_address[1], cert_fingerprint_pem(cert))
        return srv

    def run(self):
        if self.mode == "pull":
            if not (self.agent_id and self.secret):
                raise SystemExit("pull 모드는 설정 파일에 agent_id 와 secret 이 필요합니다 "
                                 "(관리 화면 '풀 모드 에이전트 등록'에서 발급)")
        else:
            while not self.enroll():
                log.warning("서버에 연결할 수 없어 30초 뒤 등록을 다시 시도합니다")
                time.sleep(30)
        log.info("SelS 에이전트 %s 시작 (agent_id=%s, 서버=%s, 모드=%s, IPS=%s)", VERSION, self.agent_id, self.base,
                 self.mode, self.fw.name if self.ips_enabled else "꺼짐")
        try:
            self.restore_blocks()
        except Exception as e:  # noqa: BLE001
            log.warning("차단 규칙 복구 오류: %s", e)
        self.restore_isolation()
        self.start_sources()
        if self.mode == "pull":
            self.start_listener()
            while True:
                try:
                    self.expire_blocks()
                except Exception as e:  # noqa: BLE001
                    log.exception("주 루프 오류: %s", e)
                time.sleep(1)
        threading.Thread(target=self.sender_loop, name="sender", daemon=True).start()
        next_hb = next_cmd = 0.0
        while True:
            now = time.time()
            try:
                if now >= next_hb:
                    self.heartbeat()
                    next_hb = now + self.hb_interval
                if now >= next_cmd:
                    self.poll_commands()
                    next_cmd = now + self.cmd_interval
                self.expire_blocks()
            except Exception as e:  # noqa: BLE001
                log.exception("주 루프 오류: %s", e)
            time.sleep(1)


# ====================================================================== 서비스 등록 안내
def service_text(cfg_path: str, target: str = "", auditd: bool = True) -> str:
    target = target or ("windows" if os.name == "nt" else "linux")
    py, me, cfg = sys.executable or "python3", os.path.abspath(__file__), os.path.abspath(cfg_path)
    if target == "windows":
        return """# 관리자 PowerShell 에서 아래 명령을 직접 실행하세요 (이 프로그램은 실행하지 않습니다).
$action = New-ScheduledTaskAction -Execute '{py}' -Argument '"{me}" --config "{cfg}"'
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'SelS Agent' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force
Start-ScheduledTask -TaskName 'SelS Agent'

# 상태 폴더(비밀키 포함) 권한 제한:
icacls "{sd}" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# 제거:
Unregister-ScheduledTask -TaskName 'SelS Agent' -Confirm:$false
""".format(py=py, me=me, cfg=cfg, sd=os.path.join(os.path.dirname(cfg), "agent_state"))
    unit = """[Unit]
Description=SelS Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={py} {me} --config {cfg}
Restart=always
RestartSec=10
User=root
NoNewPrivileges=yes
ProtectHome=read-only
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
""".format(py=py, me=me, cfg=cfg)
    audit = ("# 0) 프로세스 실행·계정 변경 기록(auditd)을 켭니다 (원하지 않으면 --no-auditd 로 이 줄 생략)" + chr(10) +
             "sudo {py} {me} --setup-auditd".format(py=py, me=me) + chr(10) * 2) if auditd else ""
    return """{audit}# 1) 아래 내용을 /etc/systemd/system/sels-agent.service 로 저장하세요.
{unit}
# 2) root 로 아래 명령을 직접 실행하세요 (이 프로그램은 실행하지 않습니다).
sudo chmod 600 {cfg}
sudo systemctl daemon-reload
sudo systemctl enable --now sels-agent
sudo systemctl status sels-agent
journalctl -u sels-agent -f
""".format(audit=audit, unit=unit, cfg=cfg)


# ====================================================================== main
def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        cfg = json.loads(f.read().decode("utf-8-sig"))
    if not isinstance(cfg, dict):
        raise SystemExit("설정 파일은 JSON 객체여야 합니다")
    return {k: v for k, v in cfg.items() if not k.startswith("_")}


def main(argv=None):
    ap = argparse.ArgumentParser(description="SelS 경량 에이전트")
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.json"))
    ap.add_argument("--enroll", action="store_true", help="서버 등록만 하고 종료")
    ap.add_argument("--install-service", nargs="?", const="", metavar="linux|windows",
                    help="서비스 등록 명령을 출력만 함(실행하지 않음)")
    ap.add_argument("--no-auditd", action="store_true", help="--install-service 안내에서 auditd 설정 단계를 뺌")
    ap.add_argument("--setup-auditd", action="store_true", help="(리눅스, root) auditd 설치 + 감사 규칙 적용 후 종료")
    ap.add_argument("--rules", default="", help="--setup-auditd 에 쓸 규칙 파일 (기본: sels.rules 자동 탐색)")
    ap.add_argument("--fingerprint", metavar="CERT", help="풀 모드 인증서(PEM)의 SHA-256 지문 출력")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    if args.install_service is not None:
        print(service_text(args.config, args.install_service, auditd=not args.no_auditd))
        return 0
    if args.fingerprint:
        print(cert_fingerprint_pem(args.fingerprint))
        return 0
    if args.setup_auditd:
        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
            print("root 권한으로 실행하세요: sudo python3 %s --setup-auditd" % os.path.abspath(__file__))
            return 1
        ok, msgs = setup_auditd(args.rules)
        print(chr(10).join(msgs))
        print("auditd 설정 완료" if ok else "auditd 설정 실패")
        return 0 if ok else 1
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    if cfg.get("log_file"):
        h = logging.handlers.RotatingFileHandler(cfg["log_file"], maxBytes=5 * 1024 * 1024, backupCount=3,
                                                 encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logging.getLogger().addHandler(h)
    agent = Agent(cfg, args.config)
    if args.enroll:
        ok = agent.enroll()
        print("등록 완료" if ok else "서버에 연결할 수 없습니다")
        return 0 if ok else 1
    try:
        agent.run()
    except KeyboardInterrupt:
        log.info("종료")
    return 0


if __name__ == "__main__":
    sys.exit(main())
