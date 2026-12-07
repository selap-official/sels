"""IPS 대응 모듈: 방화벽으로 공격 IP 를 차단/해제한다.

- mode: off(차단 안 함) | manual(대시보드 버튼으로만) | approval(룰이 차단 후보를 올리고 담당자 승인 후 차단)
        | auto(룰 기준 자동 차단)
- 자동 차단은 룰 엔진의 판단으로만 이뤄진다 (LLM 출력은 사용하지 않음).
- 화이트리스트 IP, 잘못된 IP 는 절대 차단하지 않는다. 명령은 셸 없이 인자 목록으로만 실행한다.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import unicodedata
from collections import deque

from .firewall import get_backend, v6_prefix_target, validate_ip, validate_target
from .models import Alert, sev_value
from .playbook import is_internal

log = logging.getLogger("sels.ips")
RULE_PREFIX = "SelS_Block_"
MAX_MINUTES = 525600  # 1년
ISOLATE_PREFIX = "agent:"  # 승인 대기열에서 'IP 차단'이 아니라 '서버 격리' 요청임을 나타내는 표시


MODE_KV = "ips.mode_override"   # 화면에서 바꾼 IPS 모드를 저장해 두는 자리 (다시 시작해도 유지)
MODES = ("off", "manual", "approval", "auto")
FW_VERIFY_SECONDS = 60.0        # 방화벽 전용 체인·테이블이 그대로 있는지 다시 보는 간격
FW_NOTIFY_GAP = 600.0           # 방화벽 규칙 복구 알림은 이 시간에 한 번만
PROCESSING_STALE_SECONDS = 600.0  # '처리 중'으로 이만큼 멈춰 있으면 중단된 것으로 본다


def clean_hostname(v) -> str:
    """서버 이름을 저장·비교용으로 다듬는다.

    글자와 숫자는 한글 등 어느 문자든 그대로 두고, '.', '_', '-' 도 둔다. 제어 문자, 빈칸, 경로·태그에 쓰이는
    기호처럼 나머지는 '_' 로 바꾼다. 64자를 넘으면 자른다. 비면 'unknown'.
    (예전에는 영문·숫자가 아닌 글자를 모두 '_' 로 바꿔 '관제서버-1' 과 '영업서버-1' 이 같은 이름이 되었다.)
    """
    s = unicodedata.normalize("NFC", str(v if v is not None else "")).strip()
    out = []
    for ch in s:
        if ch in "._-" or ch.isalnum() or unicodedata.category(ch) in ("Mn", "Mc"):
            out.append(ch)
        else:
            out.append("_")
    return "".join(out)[:64] or "unknown"


def legacy_hostname(v) -> str:
    """예전 방식으로 다듬은 이름 (영문·숫자·'._-' 가 아니면 모두 '_'). 예전에 등록된 이름과 견줄 때만 쓴다."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(v if v is not None else "").strip())[:64] or "unknown"


def host_key(v, legacy: bool = False) -> str:
    """비교용 짧은 이름: 다듬은 뒤 도메인 부분을 떼고 소문자로."""
    full = (legacy_hostname(v) if legacy else clean_hostname(v)).strip(".").lower()
    return full.split(".", 1)[0]


def local_name_match(hostname: str) -> str:
    """이 이름이 관제 서버 자신(이 PC)의 이름과 같은가. 도메인 부분과 대소문자는 무시한다.

    반환: 'exact'(같다) | 'legacy'(예전 방식으로 뭉개진 이름과 같아 같은 서버인지 확실하지 않다) | ''(다르다)
    양쪽을 같은 방식으로 다듬어 비교한다. 예전에 등록되어 '____-1' 처럼 저장된 이름은 이 PC 의 이름을
    예전 방식으로 다듬은 것과도 견준다.
    """
    if not str(hostname or "").strip():
        return ""
    try:
        mine = socket.gethostname()
    except OSError:
        return ""
    if not str(mine or "").strip():
        return ""
    want = host_key(hostname)
    if want == host_key(mine):
        return "exact"
    old = host_key(mine, legacy=True)
    if old != host_key(mine) and want == old:
        return "legacy"
    return ""


_iface_cache: dict = {"at": 0.0, "found": None}


def interface_addresses(now: float | None = None) -> set[str]:
    """이 PC 의 네트워크 주소만 (게이트웨이·DNS 서버는 넣지 않는다). 외부 통신 없이 알아내고 잠시 기억한다."""
    now = time.time() if now is None else now
    if _iface_cache["found"] is not None and 0 <= now - _iface_cache["at"] < NET_CACHE_SECONDS:
        return set(_iface_cache["found"])
    found: set[str] = set()

    def add(v):
        try:
            a = ipaddress.ip_address(str(v).split("%", 1)[0])
        except ValueError:
            return
        if not (a.is_loopback or a.is_unspecified or a.is_multicast):
            found.add(str(a))

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            add(info[4][0])
    except OSError:
        pass
    # UDP 소켓의 connect 는 패킷을 보내지 않고, 바깥으로 나갈 때 쓰는 내 주소만 알려 준다
    for fam, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 9))
                add(sock.getsockname()[0])
        except OSError:
            pass
    _iface_cache["at"], _iface_cache["found"] = now, set(found)
    return found


def address_may_be_local(v) -> bool:
    """에이전트가 접속해 온 주소(또는 풀 모드 주소의 호스트 부분)가 이 PC 일 수 있는가.

    루프백이거나 이 PC 의 네트워크 주소면 True. 풀 모드 에이전트는 주소 대신 이름이 들어 있을 수 있는데,
    이름은 어느 PC 인지 여기서 확인할 수 없으므로(조회하지 않는다) True 로 본다. 확실하지 않으면 자동 격리를
    하지 않고 사람에게 묻기 위해서다. 값이 없으면 False.
    """
    s = str(v or "").strip()
    if not s:
        return False
    if "://" in s:  # 주소 전체가 들어온 경우 호스트 부분만
        from urllib.parse import urlparse
        try:
            s = urlparse(s).hostname or ""
        except ValueError:
            return True
        if not s:
            return True
    s = s.strip("[]").split("%", 1)[0]
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return True  # 이름: 확인할 수 없다
    mapped = getattr(a, "ipv4_mapped", None)
    if mapped is not None:
        a = mapped
    if a.is_loopback or a.is_unspecified:
        return True
    try:
        return str(a) in interface_addresses()
    except Exception:  # noqa: BLE001  알아내지 못하면 사람에게 묻는 쪽으로
        return True


def is_local_host(hostname: str, addresses=()) -> bool:
    """이 에이전트가 관제 서버 자신(이 PC)에서 도는 것인가 (자동 격리를 막기 위한 판단).

    이름이 이 PC 의 이름과 같거나(예전 방식으로 뭉개진 이름 포함), 에이전트의 주소(addresses)가 루프백 또는
    이 PC 의 네트워크 주소면 True. 틀리게 True 가 되어도 자동 격리 대신 승인 대기로 갈 뿐이다.
    """
    if local_name_match(hostname):
        return True
    return any(address_may_be_local(a) for a in (addresses or ()) if a)


# systemd-resolved 를 쓰는 리눅스는 /etc/resolv.conf 에 127.0.0.53 만 적혀 있고, 실제 DNS 서버는 아래 파일에 있다
RESOLV_FILES = ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")
NET_CACHE_SECONDS = 300.0
_win_cache: dict = {"at": 0.0, "found": None}


def _resolv_servers(paths=RESOLV_FILES) -> list[str]:
    """resolv.conf 형식 파일들에서 nameserver 주소를 모은다. 파일이 없거나 못 읽으면 건너뛴다."""
    out: list[str] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    p = line.split()
                    if len(p) >= 2 and p[0] == "nameserver" and p[1] not in out:
                        out.append(p[1])
        except OSError:
            continue
    return out


def _parse_ipconfig(text: str) -> list[str]:
    """'ipconfig /all' 출력에서 주소 값을 모두 뽑는다 (게이트웨이·DNS·DHCP 서버 등).

    항목 이름은 Windows 표시 언어마다 달라서 이름을 보지 않고 값이 IP 주소인 줄만 고른다.
    서브넷 마스크(255.…)는 뺀다. 값 뒤의 '(기본 설정)' 같은 꼬리표와 '%12' 같은 영역 번호는 떼어 낸다.
    """
    out: list[str] = []
    for line in str(text or "").splitlines():
        val = line.rsplit(" : ", 1)[-1].strip() if " : " in line else line.strip()
        val = val.split("(", 1)[0].split("%", 1)[0].strip()
        if not val or " " in val:
            continue
        try:
            a = ipaddress.ip_address(val)
        except ValueError:
            continue
        if a.version == 4 and int(a) >= 0xF0000000:  # 서브넷 마스크·예약 대역
            continue
        if str(a) not in out:
            out.append(str(a))
    return out


def _windows_net_addresses(run=None, now: float | None = None) -> list[str]:
    """Windows 의 게이트웨이·DNS 서버 주소. 읽기만 하는 'ipconfig /all' 을 시간 제한을 두고 한 번 실행해 잠시 기억한다.

    실행할 수 없거나 시간이 넘으면 빈 목록 (오류를 내지 않는다). 시스템 설정은 바꾸지 않는다.
    """
    now = time.time() if now is None else now
    if _win_cache["found"] is not None and 0 <= now - _win_cache["at"] < NET_CACHE_SECONDS:
        return list(_win_cache["found"])
    exe = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "ipconfig.exe")
    found: list[str] = []
    try:
        p = (run or subprocess.run)([exe, "/all"], capture_output=True, timeout=5, shell=False,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if p.returncode == 0:
            found = _parse_ipconfig((p.stdout or b"").decode("ascii", errors="replace"))
    except Exception as e:  # noqa: BLE001  못 알아내도 관제는 그대로 돈다
        log.debug("ipconfig 로 게이트웨이·DNS 주소를 알아내지 못했습니다: %s", e)
    _win_cache["at"], _win_cache["found"] = now, list(found)
    return found


def own_addresses() -> list[str]:
    """이 PC 의 주소, 기본 게이트웨이와 DNS 서버 주소 (외부 통신 없이 알아낸다)."""
    found: list[str] = []

    def add(v):
        try:
            a = ipaddress.ip_address(str(v).split("%", 1)[0])
        except ValueError:
            return
        if a.is_loopback or a.is_unspecified or a.is_multicast:
            return
        if str(a) not in found:
            found.append(str(a))

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            add(info[4][0])
    except OSError:
        pass
    # UDP 소켓의 connect 는 패킷을 보내지 않고, 바깥으로 나갈 때 쓰는 내 주소만 알려 준다
    for fam, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.connect((target, 9))
                add(s.getsockname()[0])
        except OSError:
            pass
    try:  # 리눅스 기본 게이트웨이
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 2:
                    add(socket.inet_ntoa(bytes.fromhex(p[2])[::-1]))
    except (OSError, ValueError):
        pass
    for ip in _resolv_servers():  # DNS 서버 (systemd-resolved 뒤의 실제 서버 포함)
        add(ip)
    if os.name == "nt":  # Windows 게이트웨이·DNS 서버
        for ip in _windows_net_addresses():
            add(ip)
    return found


class Responder:
    def __init__(self, cfg: dict, storage):
        c = cfg.get("ips") or {}
        self.config_mode = c.get("mode", "manual")  # 설정 파일의 값
        self.mode = self.config_mode                # 지금 적용 중인 값 (화면에서 바꾼 값이 있으면 그 값)
        self.mode_override = False                  # 화면에서 바꾼 값이 적용 중인가
        try:
            self.fw = get_backend(c.get("backend", "dryrun"), block_outbound=bool(c.get("block_outbound", False)),
                                  zone=c.get("firewalld_zone", "public"))
        except ValueError as e:
            log.error("%s -> dryrun 으로 동작합니다", e)
            self.fw = get_backend("dryrun")
        self.backend = self.fw.name
        if c.get("block_outbound") and self.fw.name == "dryrun" and str(c.get("backend", "dryrun")).lower() != "dryrun":
            log.warning("block_outbound 가 켜져 있지만 쓸 수 있는 방화벽을 찾지 못해 실제로는 막지 않습니다 (dryrun)")
        # IPv6 는 공격자가 같은 /64 안에서 주소를 바꿔 가며 들어오므로, 기본으로 /64 대역 전체를 막는다.
        # IPv4 는 절대 대역으로 넓히지 않는다. 화이트리스트·이 PC 자신의 주소와 겹치는 /64 는 주소 하나만 막는다.
        self.ipv6_block_64 = bool(c.get("ipv6_block_64", True))
        self.min_sev = sev_value(c.get("auto_block_min_severity", "high"), 3)
        self.minutes = int(c.get("block_minutes", 60))
        self.whitelist = []
        for n in list(c.get("whitelist") or []) + ["127.0.0.0/8", "::1/128", "0.0.0.0/32"]:
            try:
                net = ipaddress.ip_network(str(n), strict=False)
                if net not in self.whitelist:
                    self.whitelist.append(net)
            except ValueError:
                log.warning("화이트리스트 항목 무시(형식 오류): %s", n)
        # 이 PC 자신의 주소, (리눅스) 기본 게이트웨이와 DNS 서버는 설정에 없어도 차단하지 않는다.
        # 조작된 로그 한 줄로 관제 서버가 스스로를 네트워크에서 끊는 일을 막는다.
        self.protected = []
        if c.get("protect_self", True):
            for ip in own_addresses():
                net = ipaddress.ip_network(ip, strict=False)
                if net not in self.whitelist:
                    self.whitelist.append(net)
                    self.protected.append(ip)
        # 사내(사설) 주소는 자동 차단·승인 대기에 올리지 않는다 (프록시·공유기·내부 서버를 막아 장애가 나는 것을 방지).
        # 수동 차단은 그대로 된다.
        self.auto_block_internal = bool(c.get("auto_block_internal", False))
        self.max_auto_per_hour = int(c.get("max_auto_blocks_per_hour", 200))
        self._auto_times: deque = deque()
        self._rate_lock = threading.Lock()
        self._auto_warned = 0.0
        self._unblock_retry: dict[str, float] = {}
        self.approval_hours = float(c.get("approval_expire_hours", 24))
        self.storage = storage
        self._lock = threading.Lock()
        self.remote_block = None   # fn(ip, reason, minutes) -> 에이전트 서버들에도 차단 전파
        self.remote_unblock = None
        self.on_pending = None     # fn(pending_id, ip, reason, severity) -> 승인 요청 알림
        self.isolate_agent = None  # fn(agent_id, reason, minutes) -> (ok, msg)  에이전트에 격리 명령을 보낸다
        self.on_fw_restored = None  # fn(다시 건 수, 실패 수) -> 방화벽 규칙이 사라져 다시 걸었을 때 알림
        self._fw_restoring = False
        self._fw_notified = 0.0
        self._fw_checked = 0.0
        self._fw_bad = False
        # 방화벽 규칙이 밖에서 지워진 것(nft flush ruleset, firewalld reload 등)을 백엔드가 알아채면 이 함수를 부른다
        try:
            self.fw.on_reset = self._on_fw_reset
        except Exception as e:  # noqa: BLE001
            log.debug("방화벽 백엔드에 복구 함수를 연결하지 못했습니다: %s", e)
        self._load_mode_override()

    # ---------------------------------------------------------------- 화면에서 바꾼 모드
    def _load_mode_override(self):
        """화면에서 마지막으로 고른 IPS 모드가 저장돼 있으면 그 값으로 시작한다 (설정 파일 값보다 앞선다)."""
        try:
            saved = self.storage.get_kv(MODE_KV)
        except Exception as e:  # noqa: BLE001  저장소가 준비되지 않았으면 설정 파일 값으로
            log.debug("저장된 IPS 모드를 읽지 못했습니다: %s", e)
            return
        if saved in MODES:
            self.mode, self.mode_override = saved, True
            if saved != self.config_mode:
                log.warning("IPS 모드: 화면에서 바꾼 값 '%s' 로 시작합니다 (설정 파일의 ips.mode 는 '%s'). "
                            "설정 파일 값으로 되돌리려면 대시보드에서 모드를 다시 고르세요.", saved, self.config_mode)
            else:
                log.info("IPS 모드: %s (화면에서 고른 값, 설정 파일과 같음)", saved)

    @staticmethod
    def _pick_backend(b: str) -> str:
        if b != "auto":
            return b
        if os.name == "nt":
            return "windows"
        if shutil.which("iptables"):
            return "iptables"
        return "dryrun"

    def start(self):
        # 재부팅 등으로 사라진 차단 규칙 복구 (nftables/iptables 처럼 영구 저장이 안 되는 방화벽)
        if not getattr(self.fw, "persistent", True):
            ips = [b["ip"] for b in self.storage.active_blocks()]
            if ips:
                try:
                    n, errs = self.fw.restore(ips)
                    log.info("차단 규칙 복구 %s건 (실패 %s건)", n, len(errs))
                except Exception as e:  # noqa: BLE001
                    log.warning("차단 규칙 복구 실패: %s", e)
        threading.Thread(target=self._expiry_loop, name="ips-expiry", daemon=True).start()

    def info(self) -> dict:
        return {"mode": self.mode, "config_mode": self.config_mode, "mode_override": bool(self.mode_override),
                "backend": self.fw.name if self.fw else self.backend,
                "block_minutes": self.minutes, "pending": len(self.storage.list_pending()),
                "auto_block_min_severity": self.min_sev,
                "whitelist": [str(n) for n in self.whitelist], "protected_self": list(self.protected),
                "auto_block_internal": self.auto_block_internal, "ipv6_block_64": self.ipv6_block_64,
                "block_outbound": bool(getattr(self.fw, "outbound", False)),
                "block_forward": bool(getattr(self.fw, "forward", False))}

    def set_mode(self, mode: str, persist: bool = True) -> bool:
        """IPS 모드를 바꾼다. 화면에서 마지막으로 고른 값은 저장해 두어, 다시 시작해도 그대로 적용된다
        (다시 바꾸거나 clear_mode_override 로 지울 때까지). 반환: 저장까지 됐으면 True."""
        if mode not in MODES:
            raise ValueError("mode 는 off/manual/approval/auto 중 하나")
        before = self.mode
        self.mode = mode
        if not persist:
            return False
        try:
            self.storage.set_kv(MODE_KV, mode)
        except Exception as e:  # noqa: BLE001
            log.error("IPS 모드를 '%s' 로 바꿨지만 저장하지 못했습니다. 다시 시작하면 설정 파일 값(%s)으로 돌아갑니다: %s",
                      mode, self.config_mode, e)
            return False
        self.mode_override = True
        log.warning("IPS 모드 변경: %s -> %s (저장됨. 다시 시작해도 유지, 설정 파일 값은 %s)", before, mode, self.config_mode)
        return True

    def clear_mode_override(self) -> str:
        """화면에서 바꾼 값을 지우고 설정 파일의 값으로 돌아간다. 반환: 적용된 모드."""
        self.storage.set_kv(MODE_KV, "")
        self.mode_override = False
        self.mode = self.config_mode
        log.warning("IPS 모드: 화면에서 바꾼 값을 지우고 설정 파일 값 '%s' 로 돌아갑니다", self.mode)
        return self.mode

    def check_ip(self, ip: str) -> str:
        # 먼저 정규화한다. '::ffff:192.168.0.1' 같은 IPv4 매핑 주소를 그대로 화이트리스트와 비교하면
        # 통과한 뒤 방화벽에는 192.168.0.1 로 들어가 화이트리스트가 무력화된다.
        norm = validate_ip(ip)  # 잘못된 값이면 ValueError
        addr = ipaddress.ip_address(norm)
        if any(addr in n for n in self.whitelist if n.version == addr.version):
            raise ValueError(f"{addr} 는 화이트리스트(또는 이 PC 자신의 주소)에 있어 차단할 수 없습니다")
        if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
            raise ValueError(f"{addr} 는 차단 대상이 될 수 없는 주소입니다")
        return norm

    def _v6_overlap(self, net) -> bool:
        return any(n.version == 6 and n.overlaps(net) for n in self.whitelist)

    def check_target(self, target: str) -> str:
        """차단 대상(단일 주소 또는 /64 이상 IPv6 대역) 검사. 대역은 화이트리스트와 '겹치기만 해도' 거부한다."""
        if not isinstance(target, str) or "/" not in target:
            return self.check_ip(target)
        norm = validate_target(target)  # IPv4 대역, /64 보다 넓은 IPv6 대역이면 ValueError
        if "/" not in norm:
            return self.check_ip(norm)
        net = ipaddress.ip_network(norm)
        if self._v6_overlap(net):
            raise ValueError(f"{net} 대역에 화이트리스트(또는 이 PC 자신의 주소)가 들어 있어 차단할 수 없습니다")
        if net.is_unspecified or net.is_multicast or net.is_loopback or net.is_link_local:
            raise ValueError(f"{net} 는 차단 대상이 될 수 없는 대역입니다")
        return norm

    def block_target(self, ip: str) -> str:
        """실제로 방화벽에 넣을 대상. IPv4 는 주소 하나, IPv6 는 (설정이 켜져 있으면) 그 주소의 /64 대역.

        /64 가 화이트리스트·이 PC 자신의 주소와 겹치면 대역으로 넓히지 않고 주소 하나만 막는다.
        바깥에서 대역 문자열을 직접 넣을 수는 없다 (check_ip 가 '/' 를 거부). 자동으로 /64 보다 넓어지는 일은 없다.
        """
        norm = self.check_ip(ip)
        if ":" not in norm or not self.ipv6_block_64:
            return norm
        target = v6_prefix_target(norm)
        if self._v6_overlap(ipaddress.ip_network(target)):
            log.info("%s 의 /64 대역에 화이트리스트(또는 이 PC 자신의) 주소가 있어 주소 하나만 차단합니다", norm)
            return norm
        return target

    # ---------------------------------------------------------------- 백엔드 명령
    def _cmd(self, ip: str, add: bool) -> list[str] | None:
        v6 = ":" in ip
        if self.backend == "windows":
            name = f"name={RULE_PREFIX}{ip}"
            if add:
                return ["netsh", "advfirewall", "firewall", "add", "rule", name, "dir=in", "action=block",
                        f"remoteip={ip}", "enable=yes"]
            return ["netsh", "advfirewall", "firewall", "delete", "rule", name]
        if self.backend == "iptables":
            return ["ip6tables" if v6 else "iptables", "-I" if add else "-D", "INPUT", "-s", ip, "-j", "DROP",
                    "-m", "comment", "--comment", "sels"]
        return None  # dryrun

    def _run(self, ip: str, add: bool) -> tuple[bool, str]:
        if self.fw is not None:
            try:
                return self.fw.block(ip) if add else self.fw.unblock(ip)
            except Exception as e:  # noqa: BLE001
                return False, f"{self.fw.name}: 실행 오류 {e}"
        cmd = self._cmd(ip, add)
        if cmd is None:
            return True, f"[dryrun] {'차단' if add else '해제'} 시뮬레이션 (실제 방화벽 변경 없음)"
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=20, shell=False)
            out = (p.stdout or b"").decode(errors="replace").strip() + " " + \
                  (p.stderr or b"").decode(errors="replace").strip()
            if p.returncode == 0:
                return True, f"{self.backend}: 성공"
            return False, f"{self.backend}: 실패(코드 {p.returncode}) {out.strip()[:200]} - 관리자 권한으로 실행했는지 확인"
        except Exception as e:  # noqa: BLE001
            return False, f"{self.backend}: 실행 오류 {e}"

    # ---------------------------------------------------------------- 공개 API
    def block(self, ip: str, reason: str, alert_id: int | None = None, minutes: int | None = None,
              by: str = "manual") -> tuple[bool, str]:
        if self.mode == "off":
            return False, "IPS 가 꺼져 있습니다 (mode=off)"
        try:
            asked = ip
            ip = self.block_target(ip)  # IPv6 는 /64 대역이 될 수 있다
            # 방화벽을 건드리기 전에 값을 모두 확정한다 (규칙만 남고 기록이 없는 차단이 생기지 않게)
            mins = self.minutes if minutes is None else int(minutes)
            if not 0 <= mins <= MAX_MINUTES:
                raise ValueError(f"차단 시간은 0(영구)~{MAX_MINUTES}분 사이여야 합니다")
            if alert_id is not None and not 0 < int(alert_id) < 2 ** 63:
                raise ValueError("alert_id 값이 올바르지 않습니다")
        except (ValueError, TypeError, OverflowError) as e:
            return False, str(e)
        expires = time.time() + mins * 60 if mins > 0 else None
        reason = str(reason or "")[:300]
        with self._lock:
            if self.storage.is_blocked(ip):
                return True, f"{ip} 는 이미 차단 중입니다"
            ok, msg = self._run(ip, add=True)
            try:
                self.storage.add_block(ip, expires, reason, alert_id, by, self.backend, ok, msg)
            except Exception as e:  # noqa: BLE001  기록에 실패하면 방화벽 규칙도 되돌린다
                log.error("차단 기록 실패 - 방화벽 규칙을 되돌립니다 (%s): %s", ip, e)
                if ok:
                    self._run(ip, add=False)
                return False, f"차단 기록 실패: {e}"
            self._unblock_retry.pop(ip, None)
        if ok and "/" in ip:
            msg += f" (IPv6 는 주소를 바꿔 가며 들어올 수 있어 {str(asked).strip()} 가 속한 {ip} 대역을 차단)"
        log.warning("IPS 차단 %s (%s) by=%s -> %s", ip, reason, by, msg)
        if ok and self.remote_block:
            try:
                n = self.remote_block(ip, reason, mins)
                if n:
                    msg += f" / 에이전트 {n}대에 차단 명령 전송"
            except Exception as e:  # noqa: BLE001
                log.warning("원격 차단 전파 실패: %s", e)
        return ok, msg

    def unblock(self, ip: str, why: str = "수동 해제") -> tuple[bool, str]:
        try:
            ip = validate_target(ip)
            # /64 로 막은 IPv6 는 그 안의 주소 하나로 해제를 요청해도 대역 차단을 푼다
            if ":" in ip and "/" not in ip and not self.storage.is_blocked(ip, exact=True):
                net = v6_prefix_target(ip)
                if self.storage.is_blocked(net, exact=True):
                    ip = net
        except (ValueError, AttributeError) as e:
            return False, str(e)
        with self._lock:
            ok, msg = self._run(ip, add=False)
            if not ok:
                # 방화벽에서 못 지웠으면 '해제됨'으로 기록하지 않는다 (규칙은 남았는데 화면에는 해제로 보이는 것을 방지).
                # 차단 목록에 그대로 남고, 만료 처리 때 다시 시도한다.
                self._unblock_retry[ip] = time.time() + 300
                log.warning("IPS 해제 실패 %s (%s) -> %s", ip, why, msg)
                return False, f"방화벽에서 해제하지 못했습니다. 차단은 그대로입니다: {msg}"
            self._unblock_retry.pop(ip, None)
            self.storage.deactivate_block(ip, f"{why}: {msg}")
        log.warning("IPS 해제 %s (%s) -> %s", ip, why, msg)
        if self.remote_unblock:
            try:
                self.remote_unblock(ip)
            except Exception as e:  # noqa: BLE001
                log.warning("원격 해제 전파 실패: %s", e)
        return ok, msg

    # ---------------------------------------------------------------- 승인 대기열
    def approve(self, pid: int, by: str) -> tuple[bool, str]:
        p = self.storage.get_pending(pid)
        if not p or p["status"] != "pending":
            return False, "승인 대기 중인 항목이 아닙니다"
        # 먼저 DB 에서 이 항목을 '처리 중'으로 잡는다 (UPDATE 한 번, 대기 중일 때만 성공).
        # 두 사람이 동시에 승인하거나 승인과 거부가 겹쳐도 한쪽만 통과해, 명령이 두 번 나가거나
        # 격리는 됐는데 기록은 '거부'로 남는 일이 없다.
        if not self.storage.claim_pending(pid, by):
            return False, "이미 다른 사람이 처리했거나 처리 중인 항목입니다"
        iso = str(p["ip"]).startswith(ISOLATE_PREFIX)
        try:
            if iso:  # 서버 격리 요청 (랜섬웨어 미끼 등)
                if self.mode == "off":
                    ok, msg = False, "IPS 가 꺼져 있습니다 (mode=off)"
                elif self.isolate_agent is None:
                    ok, msg = False, "서버 에이전트 기능이 꺼져 있어 격리할 수 없습니다"
                else:
                    # 요청할 때 정한 격리 시간(예: canary.isolate_minutes)을 그대로 쓴다. 없으면 에이전트 기본값.
                    mins = p.get("minutes")
                    mins = int(mins) if isinstance(mins, int) and not isinstance(mins, bool) and mins > 0 else None
                    ok, msg = self.isolate_agent(p["ip"][len(ISOLATE_PREFIX):], f"승인({by}): {p['reason']}"[:200], mins)
            else:
                ok, msg = self.block(p["ip"], f"승인({by}): {p['reason']}", p["alert_id"], None, by=f"approved:{by}")
        except Exception as e:  # noqa: BLE001  실패는 '실패'로 남긴다 (다시 대기로 돌리지 않는다: 명령이 나갔을 수 있다)
            ok, msg = False, f"{'격리 명령' if iso else '차단'} 실패: {e}"
        if not self.storage.finish_pending(pid, "approved" if ok else "failed", by, str(msg)):
            log.error("승인 요청 #%s 의 결과를 기록하지 못했습니다 (결과: %s)", pid, msg)
        if iso:
            log.warning("서버 격리 승인 #%s by=%s -> %s", pid, by, msg)
        return ok, msg

    def reject(self, pid: int, by: str) -> tuple[bool, str]:
        if self.storage.decide_pending(pid, "rejected", by, "거부"):
            return True, "차단 요청을 거부했습니다"
        return False, "승인 대기 중인 항목이 아닙니다"

    def request_isolation(self, agent_id: str, hostname: str, reason: str, alert_id: int | None = None,
                          severity: int = 4, minutes: int | None = None, addresses=(),
                          uncertain: bool = False) -> tuple[str, str]:
        """서버 격리 요청 (랜섬웨어 미끼가 울렸을 때 등). 반환 (결과, 메시지).

        결과: off(아무것도 안 함) | unavailable | isolated·failed(mode=auto 에서 바로 명령)
              | pending(승인 대기열에 올림) | duplicate(이미 대기 중)
        mode 가 auto 일 때만 사람 승인 없이 격리한다. manual·approval(그리고 익히는 기간)에는 승인 대기로 올리고,
        담당자가 대시보드의 '차단 승인 대기'에서 승인해야 격리된다.
        관제 서버 자신(이 PC)은 mode 가 auto 여도 자동으로 격리하지 않고 항상 승인 대기로 올린다.
        스스로를 끊으면 대시보드와 에이전트 수집이 가장 필요한 순간에 멈추기 때문이다.
        요청한 격리 시간(minutes)과 경보 번호(alert_id)는 승인 대기 항목에 함께 저장해 승인할 때 그대로 쓴다.
        addresses: 그 에이전트가 접속해 온 주소들. 루프백이거나 이 PC 의 주소면 이름이 달라도 관제 서버 자신으로 본다.
        uncertain: 어느 서버인지 확실하지 않을 때(예전 방식으로 뭉개져 저장된 이름 등) True. 자동으로 격리하지 않는다.
        """
        mode = self.mode
        name = local_name_match(hostname)
        by_addr = any(address_may_be_local(a) for a in (addresses or ()) if a)
        local = bool(name) or by_addr
        if name == "legacy" and not by_addr:
            uncertain = True  # 뭉개진 이름만 같다: 관제 서버 자신일 수도, 이름이 비슷한 다른 서버일 수도 있다
        if (local or uncertain) and mode == "auto":
            mode = "approval"
        if mode == "auto" and self.hold_auto is not None:
            try:
                if self.hold_auto():
                    mode = "approval"
            except Exception as e:  # noqa: BLE001  판단이 실패하면 사람에게 묻는 쪽으로
                log.warning("익히는 기간 확인 오류: %s", e)
                mode = "approval"
        if mode == "off":
            return "off", "IPS 가 꺼져 있어 격리를 요청하지 않습니다 (mode=off)"
        if self.isolate_agent is None:
            return "unavailable", "서버 에이전트 기능이 꺼져 있어 격리할 수 없습니다"
        reason = str(reason or "")
        if uncertain:
            reason = (f"[서버 이름 확인 필요] {reason} (등록된 이름 '{str(hostname)[:64]}' 만으로는 어느 서버인지 확실하지 "
                      "않습니다. 관제 서버 자신일 수 있으니 에이전트 목록에서 주소를 확인한 뒤 승인하세요)")
        elif local:
            reason = f"[관제 서버 자신] {reason} (격리하면 대시보드와 에이전트 수집이 끊깁니다)"
        reason = reason[:300]
        try:
            minutes = int(minutes) if minutes is not None else None
            if minutes is not None and not 0 < minutes <= MAX_MINUTES:
                minutes = None
        except (TypeError, ValueError):
            minutes = None
        try:
            alert_id = int(alert_id) if alert_id is not None and 0 < int(alert_id) < 2 ** 63 else None
        except (TypeError, ValueError, OverflowError):
            alert_id = None
        if mode == "auto":
            try:
                ok, msg = self.isolate_agent(agent_id, reason[:200], minutes)
            except Exception as e:  # noqa: BLE001
                ok, msg = False, f"격리 명령 실패: {e}"
            log.warning("서버 자동 격리 %s(%s) -> %s", hostname, agent_id, msg)
            return ("isolated" if ok else "failed"), msg
        pid = self.storage.add_pending(ISOLATE_PREFIX + str(agent_id), reason, alert_id, severity, minutes)
        if not pid:
            return "duplicate", "이미 격리 승인 대기 중입니다"
        log.warning("서버 격리 승인 대기 #%s %s(%s): %s", pid, hostname, agent_id, reason)
        if self.on_pending:
            try:
                self.on_pending(pid, f"서버 {hostname} 통신(격리)", reason, severity)
            except Exception as e:  # noqa: BLE001
                log.warning("승인 요청 알림 실패: %s", e)
        return "pending", f"격리 승인 대기 #{pid} 로 올렸습니다 (대시보드에서 승인하면 격리됩니다)"

    hold_auto = None  # fn() -> True 면 자동 차단 대신 승인 대기로 올린다 (익히는 기간)

    def on_alert(self, a: Alert, alert_id: int):
        mode = self.mode
        if mode == "auto" and self.hold_auto is not None:
            try:
                if self.hold_auto():
                    mode = "approval"
            except Exception as e:  # noqa: BLE001  판단이 실패하면 사람에게 묻는 쪽으로
                log.warning("익히는 기간 확인 오류: %s", e)
                mode = "approval"
        if mode not in ("auto", "approval") or not a.block or not a.src_ip or a.severity < self.min_sev:
            return
        if not self.auto_block_internal and is_internal(a.src_ip):
            log.info("사내 주소 %s 는 자동 차단하지 않습니다 (경보 #%s). 필요하면 대시보드에서 수동 차단하세요.",
                     a.src_ip, alert_id)
            return
        # 화이트리스트·이 PC 자신의 주소·이미 차단 중인 주소를 먼저 걸러 낸다.
        # 어차피 막지 않을 경보가 시간당 자동 차단 한도를 써 버려 진짜 공격자를 못 막는 일이 없게 한다.
        try:
            ip = self.check_ip(a.src_ip)
        except ValueError:
            return
        if self.storage.is_blocked(ip):
            return
        if mode == "auto" and not self._auto_allowed():  # 한도는 실제로 차단을 시도할 때만 쓴다
            return
        if mode == "approval":
            pid = self.storage.add_pending(ip, a.title, alert_id, a.severity)
            if pid and self.on_pending:
                try:
                    self.on_pending(pid, ip, a.title, a.severity)
                except Exception as e:  # noqa: BLE001
                    log.warning("승인 요청 알림 실패: %s", e)
            return
        threading.Thread(target=self.block, args=(a.src_ip, f"자동: {a.title}", alert_id, None, "auto"),
                         daemon=True).start()

    def _auto_allowed(self) -> bool:
        """자동 차단 속도 제한. 출발지를 위조한 로그가 쏟아질 때 방화벽 규칙이 끝없이 늘어나는 것을 막는다."""
        if self.max_auto_per_hour <= 0:
            return True
        now = time.time()
        with self._rate_lock:  # 엔진 잠금 안에서 불리므로, 방화벽 명령 동안 잡혀 있는 _lock 과 따로 둔다
            while self._auto_times and self._auto_times[0] < now - 3600:
                self._auto_times.popleft()
            if len(self._auto_times) >= self.max_auto_per_hour:
                if now - self._auto_warned > 600:
                    self._auto_warned = now
                    log.warning("자동 차단이 시간당 상한(%d건)에 도달해 잠시 멈춥니다. 대량 공격이거나 위조된 로그일 수 "
                                "있습니다. 경보를 확인하고 필요하면 수동으로 차단하세요.", self.max_auto_per_hour)
                return False
            self._auto_times.append(now)
            return True

    def expire_once(self, now: float | None = None):
        now = now or time.time()
        for b in self.storage.active_blocks():
            if b["expires"] and b["expires"] < now and self._unblock_retry.get(b["ip"], 0) <= now:
                self.unblock(b["ip"], "차단 기간 만료")
        self.storage.expire_pending(self.approval_hours * 3600)
        # 승인 처리 도중 프로그램이 멈춰 '처리 중'으로 남은 항목은 '실패'로 닫는다 (다시 대기로 돌리지 않는다)
        fail_stale = getattr(self.storage, "fail_stale_processing", None)
        if callable(fail_stale):
            n = fail_stale(PROCESSING_STALE_SECONDS)
            if n:
                log.warning("처리 도중 멈춘 승인 요청 %d건을 '실패'로 닫았습니다. 차단·격리가 실제로 됐는지 확인하세요.", n)

    # ---------------------------------------------------------------- 방화벽 규칙 지키기
    def _on_fw_reset(self):
        """방화벽 백엔드가 '전용 테이블·체인이 밖에서 지워졌다'를 알아채고 다시 만든 뒤에 부른다.

        저장소에 남아 있는 차단 중인 대상을 모두 다시 건다 (시작할 때 하는 복구와 같다. 이미 있으면 그대로 둔다).
        백엔드가 차단·확인 도중에 부르므로 여기서는 Responder 의 잠금을 잡지 않는다.
        """
        if self._fw_restoring:
            return
        self._fw_restoring = True
        try:
            ips = [b["ip"] for b in self.storage.active_blocks()]
            n, errs = self.fw.restore(ips) if ips else (0, [])
            log.warning("방화벽 규칙이 밖에서 지워져 차단 %d건을 다시 걸었습니다 (실패 %d건)", n, len(errs))
            self._notify_fw_restored(n, len(errs))
        except Exception as e:  # noqa: BLE001
            log.error("방화벽 규칙을 다시 걸지 못했습니다: %s", e)
        finally:
            self._fw_restoring = False

    def _notify_fw_restored(self, n: int, failed: int):
        now = time.time()
        if not callable(self.on_fw_restored) or now - self._fw_notified < FW_NOTIFY_GAP:
            return
        self._fw_notified = now

        def _go(fn=self.on_fw_restored):
            try:
                fn(n, failed)
            except Exception as e:  # noqa: BLE001
                log.warning("방화벽 규칙 복구 알림 실패: %s", e)
        threading.Thread(target=_go, name="ips-fw-notify", daemon=True).start()

    def verify_firewall(self) -> bool:
        """방화벽의 전용 테이블·체인이 그대로 있는지 확인한다. 사라졌으면 백엔드가 다시 만들고 _on_fw_reset 을 부른다.

        차단 중인 대상이 없으면 확인하지 않는다 (지킬 규칙이 없다). 확인 기능이 없는 백엔드는 그대로 True.
        """
        self._fw_checked = time.time()
        fn = getattr(self.fw, "verify", None)
        if not callable(fn) or not self.storage.active_blocks():
            return True
        try:
            with self._lock:  # 차단·해제 명령과 겹치지 않게
                ok = bool(fn())
        except Exception as e:  # noqa: BLE001
            ok = False
            log.debug("방화벽 확인 오류: %s", e)
        if not ok and not self._fw_bad:
            log.warning("방화벽(%s)의 차단 규칙 자리를 확인하거나 다시 만들지 못했습니다. 차단이 듣지 않을 수 있습니다. "
                        "관리자 권한과 방화벽 상태를 확인하세요.", getattr(self.fw, "name", self.backend))
        self._fw_bad = not ok
        return ok

    def _expiry_loop(self):
        while True:
            try:
                self.expire_once()
            except Exception as e:  # noqa: BLE001  만료 스레드가 죽으면 차단이 영영 풀리지 않는다
                log.warning("차단 만료 처리 오류: %s", e)
            try:
                if time.time() - self._fw_checked >= FW_VERIFY_SECONDS:
                    self.verify_firewall()
            except Exception as e:  # noqa: BLE001
                log.warning("방화벽 확인 오류: %s", e)
            time.sleep(30)
