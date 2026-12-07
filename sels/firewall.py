"""방화벽 백엔드: IP 차단/해제를 운영체제 방화벽에 맡긴다.

공통 인터페이스 Backend:
    name, persistent, available() -> bool, block(대상) -> (ok, msg), unblock(대상) -> (ok, msg),
    list_blocked() -> set[str] (최선 노력), restore(대상들) -> (성공 수, 실패 목록)

차단 대상은 단일 IPv4/IPv6 주소, 또는 /64 이상으로 좁은 IPv6 대역이다 (validate_target).
IPv4 대역과 /64 보다 넓은 IPv6 대역은 어떤 경로로도 차단하지 않는다.

막는 방향
- 들어오는 연결: 모든 백엔드.
- 컨테이너로 전달되는 연결(FORWARD): nftables(forward 훅), iptables(DOCKER-USER, 없으면 FORWARD).
  ufw·firewalld 는 컨테이너 트래픽을 막지 못하므로 경고를 남긴다.
- 나가는 연결(block_outbound: true): windows, nftables, iptables, ufw, firewalld(direct 규칙).

밖에서 규칙이 지워졌을 때 (nft flush ruleset, firewalld reload 등)
- nftables·iptables 백엔드는 차단이 '테이블·체인 없음'으로 실패하면 다시 만들고 한 번 더 시도한다.
  그때 이 프로세스가 걸어 둔 차단(_want)을 다시 걸고, on_reset 함수가 있으면 부른다.
- 차단할 때 VERIFY_EVERY 초마다 체인·점프를 다시 확인한다. 주기적으로 verify() 를 불러도 된다.
- 여러 단계 가운데 뒤 단계가 실패하면 이번에 넣은 앞 단계는 되돌리고 실패를 돌려준다.

보안 원칙
- 모든 명령은 인자 목록(argv)으로, shell=False, timeout 을 두고 실행한다.
- 대상은 argv 를 만들기 '전에' ipaddress 로 검증한다. 검증에 실패하면 명령을 만들지 않는다.
- 백엔드마다 SelS 전용 규칙/테이블/체인만 건드린다.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import subprocess
import sys
import time

log =logging.getLogger("sels.firewall")
RULE_PREFIX = "SelS_Block_"
NFT_TABLE = "sels"
IPT_CHAIN = "SELS"          # INPUT 에서 점프
IPT_FWD = "SELS_FWD"        # DOCKER-USER(없으면 FORWARD)에서 점프
IPT_OUT = "SELS_OUT"        # OUTPUT 에서 점프 (block_outbound 일 때만 만든다)
COMMENT = "sels"
V6_MIN_PREFIX = 64              # 이보다 넓은 IPv6 대역은 차단하지 않는다


def validate_ip(ip) -> str:
    """단일 IPv4/IPv6 주소만 허용한다 (대역, 스코프 ID, 공백, 기타 문자는 거부). 정규화된 문자열을 돌려준다."""
    if not isinstance(ip, str):
        raise ValueError("IP 주소는 문자열이어야 합니다")
    s = ip.strip()
    if not s or len(s) > 45 or "%" in s or "/" in s or any(c.isspace() for c in s):
        raise ValueError(f"올바르지 않은 IP 주소: {ip!r}")
    addr = ipaddress.ip_address(s)  # 실패하면 ValueError
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def validate_target(target) -> str:
    """차단 대상 검증: 단일 주소, 또는 /64~/128 IPv6 대역. 정규화된 문자열을 돌려준다.

    IPv4 대역, /64 보다 넓은 IPv6 대역, IPv4 매핑 주소의 대역은 ValueError.
    """
    if not isinstance(target, str) or "/" not in target:
        return validate_ip(target)
    s = target.strip()
    if len(s) > 49 or "%" in s or any(c.isspace() for c in s):
        raise ValueError(f"올바르지 않은 차단 대상: {target!r}")
    addr_s, _, plen_s = s.partition("/")
    if not re.fullmatch(r"[0-9]{1,3}", plen_s):
        raise ValueError(f"올바르지 않은 차단 대상: {target!r}")
    addr = ipaddress.ip_address(addr_s)  # 실패하면 ValueError
    if not isinstance(addr, ipaddress.IPv6Address) or addr.ipv4_mapped:
        raise ValueError("IPv4 는 대역으로 차단할 수 없습니다 (IP 주소 하나만 지정)")
    plen = int(plen_s)
    if not V6_MIN_PREFIX <= plen <= 128:
        raise ValueError(f"IPv6 대역은 /{V6_MIN_PREFIX} 보다 넓게 차단할 수 없습니다: {target!r}")
    if plen == 128:
        return str(addr)
    return str(ipaddress.ip_network(f"{addr}/{plen}", strict=False))


def v6_prefix_target(ip: str, prefix: int = V6_MIN_PREFIX) -> str:
    """IPv6 주소가 속한 /64 대역 문자열. IPv4 는 그대로 돌려준다 (IPv4 는 대역으로 넓히지 않는다)."""
    ip = validate_ip(ip)
    if not _is_v6(ip):
        return ip
    return validate_target(f"{ip}/{max(int(prefix), V6_MIN_PREFIX)}")


def _linux() -> bool:
    return sys.platform.startswith("linux")


def _is_v6(ip: str) -> bool:
    return ":" in ip


def _is_net(target: str) -> bool:
    return "/" in target


def _text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        for enc in ("utf-8", "cp949"):
            try:
                return v.decode(enc)
            except UnicodeDecodeError:
                continue
        return v.decode("utf-8", errors="replace")
    return str(v)


def _host_or_net(addr: str, plen: str) -> str:
    """`주소` 또는 `주소/길이` 를 차단 대상으로 읽는다. 길이는 주소 종류에 맞춰 해석한다.

    호스트 길이(IPv4 /32, IPv6 /128)면 주소 하나로 본다. 예전에는 '/32' 를 주소 종류와 관계없이 떼어 버려
    `2001:db8::/32`(IPv6 대역)가 주소 `2001:db8::` 하나로 읽혔다. 이제 그런 넓은 대역은 차단 대상이 아니므로
    ValueError 가 나고(목록에 넣지 않는다), /64 이상 IPv6 대역은 대역 그대로 돌려준다.
    """
    if not plen:
        return validate_target(addr)
    ip = ipaddress.ip_address(addr)  # 실패하면 ValueError
    if int(plen) == ip.max_prefixlen:
        return validate_target(addr)
    return validate_target(f"{addr}/{plen}")


def _ips_in(text: str) -> set[str]:
    """출력 문자열에서 차단 대상(IP 또는 /64 이상 IPv6 대역)처럼 보이는 토큰을 뽑아 검증된 것만 돌려준다.

    토큰을 먼저 그대로 검증한다. `2001:db8:1:2::` 나 `::2` 처럼 콜론으로 시작하거나 끝나는 주소가 있기 때문이다.
    그대로는 주소가 아닐 때만 앞뒤에 붙은 문장 부호(. :)를 하나씩 떼어 가며 다시 본다.
    """
    out = set()
    for tok in re.findall(r"[0-9A-Fa-f:.]{3,45}(?:/\d{1,3})?", text):
        addr, slash, plen = tok.partition("/")
        lead = len(addr) - len(addr.lstrip(".:"))
        trail = len(addr) - len(addr.rstrip(".:"))
        found = None
        for cut in range(lead + trail + 1):          # 적게 뗀 것부터
            for a in range(min(cut, lead) + 1):
                b = cut - a
                if b > trail:
                    continue
                cand = addr[a:len(addr) - b] if b else addr[a:]
                try:
                    found = _host_or_net(cand, plen)
                    break
                except ValueError:
                    continue
            if found:
                break
        if found:
            out.add(found)
    return out


def _bounds(target: str) -> tuple[int, int]:
    """차단 대상(주소 또는 대역)의 처음·끝 주소를 정수로."""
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


def _same_target(tok: str, ip: str) -> bool:
    try:
        return validate_target(tok) == ip
    except ValueError:
        return False


def _range_nets(lo: int, hi: int) -> list:
    """IPv6 주소 구간 [lo, hi] 를 대역 목록으로."""
    if lo > hi:
        return []
    return list(ipaddress.summarize_address_range(ipaddress.IPv6Address(lo), ipaddress.IPv6Address(hi)))


# 테이블·체인·집합이 사라졌을 때 나오는 오류 문구 (nft / iptables / iptables-nft)
_MISSING_RE = re.compile(r"No such file or directory|No chain/target/match|does not exist", re.I)
VERIFY_EVERY = 60.0   # 이 시간이 지나면 다음 차단 때 체인·점프가 그대로 있는지 다시 확인한다 (초)


class Backend:
    name = "base"
    persistent = False  # 재부팅 후에도 규칙이 남는가
    forward = False     # 컨테이너로 전달되는 연결(FORWARD)도 막는가

    def __init__(self, runner=subprocess.run, which=shutil.which, timeout: float = 20.0, **opts):
        self.runner, self.which, self.timeout, self.opts = runner, which, float(timeout), opts
        self.outbound = bool(opts.get("block_outbound"))
        self._warned: set[str] = set()
        # 이 프로세스가 걸어 둔 차단: 대상 -> 만료 기한(단조 시계) 또는 None. 방화벽 쪽 테이블·체인이 밖에서
        # 지워졌을 때(nft flush ruleset, firewalld reload 등) 다시 거는 데 쓴다.
        self._want: dict[str, float | None] = {}
        self._recovering = False
        # 다시 만든 뒤에 부르는 함수(선택). 호출하는 쪽이 가진 차단 목록으로 restore() 를 다시 돌리고 싶을 때 넣는다.
        self.on_reset = opts.get("on_reset")

    # -------------------------------------------------- 명령 실행
    def _run(self, argv: list[str], input_text: str | None = None) -> tuple[int, str]:
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
        kw = {"capture_output": True, "timeout": self.timeout, "shell": False}
        if input_text is not None:
            kw["input"] = input_text.encode("utf-8")
        if os.name != "nt":
            kw["env"] = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LC_ALL": "C", "LANG": "C"}
        try:
            p = self.runner(argv, **kw)
        except FileNotFoundError:
            return 127, f"{argv[0]} 명령을 찾을 수 없습니다"
        except subprocess.TimeoutExpired:
            return 124, f"{argv[0]} 시간 초과"
        except Exception as e:  # noqa: BLE001
            return 1, f"{argv[0]} 실행 오류: {e}"
        out = (_text(getattr(p, "stdout", "")) + " " + _text(getattr(p, "stderr", ""))).strip()
        return int(getattr(p, "returncode", 1) or 0), out

    def _fail(self, rc: int, out: str) -> tuple[bool, str]:
        return False, f"{self.name}: 실패(코드 {rc}) {out[:200]} - 관리자(root) 권한으로 실행했는지 확인"

    def _warn_once(self, key: str, msg: str, *args):
        if key not in self._warned:
            self._warned.add(key)
            log.warning(msg, *args)

    def _warn_no_forward(self):
        """컨테이너 트래픽을 막지 못하는 백엔드에서, 컨테이너 도구가 보이면 한 번 알린다."""
        try:
            has = any(self.which(n) for n in ("docker", "dockerd", "podman"))
        except Exception:  # noqa: BLE001
            has = False
        if has:
            self._warn_once("forward", "%s 백엔드는 컨테이너(Docker 등)로 전달되는 연결을 막지 못합니다. 차단한 IP 가 "
                            "컨테이너에 공개된 포트에는 계속 접속할 수 있습니다. ips.backend 를 nftables 또는 iptables "
                            "로 바꾸면 전달 경로도 함께 막습니다.", self.name)

    # -------------------------------------------------- 사라진 규칙 다시 걸기
    def _remember(self, ip: str, timeout_s=None):
        try:
            t = int(timeout_s or 0)
        except (TypeError, ValueError):
            t = 0
        self._want[ip] = (time.monotonic() + t) if t > 0 else None

    def _reapply(self, only=None):
        """기억해 둔 차단을 다시 건다 (only: 대상을 고르는 함수). 그 뒤 on_reset 이 있으면 부른다."""
        n = bad = 0
        for ip, deadline in list(self._want.items()):
            if only is not None and not only(ip):
                continue
            left = None
            if deadline is not None:
                left = int(deadline - time.monotonic())
                if left <= 0:
                    self._want.pop(ip, None)
                    continue
            try:
                ok = self._block_raw(ip, left)[0]
            except Exception:  # noqa: BLE001
                ok = False
            n, bad = n + int(ok), bad + int(not ok)
        if n or bad:
            log.warning("%s: 방화벽 규칙이 사라져 차단 %d건을 다시 걸었습니다 (실패 %d건)", self.name, n, bad)
        if callable(self.on_reset):
            try:
                self.on_reset()
            except Exception as e:  # noqa: BLE001
                log.warning("%s: on_reset 실행 오류: %s", self.name, e)

    def _block_raw(self, ip: str, timeout_s=None) -> tuple:
        """복구 없이 한 번만 거는 차단. 반환의 앞 두 값은 (ok, 메시지)."""
        return self.block(ip)

    def verify(self) -> bool:
        """전용 테이블·체인이 그대로 있는지 지금 확인하고, 사라졌으면 다시 만들어 차단을 다시 건다.
        주기적으로 불러도 된다. 확인할 것이 없는 백엔드는 항상 True."""
        return True

    # -------------------------------------------------- 인터페이스
    def available(self) -> bool:
        return False

    def block(self, ip: str) -> tuple[bool, str]:
        raise NotImplementedError

    def unblock(self, ip: str) -> tuple[bool, str]:
        raise NotImplementedError

    def list_blocked(self) -> set[str]:
        return set()

    def restore(self, ips) -> tuple[int, list]:
        """재부팅 등으로 사라진 차단을 다시 적용한다 (이미 있으면 그대로 둔다)."""
        ok_n, failed = 0, []
        for ip in ips or []:
            try:
                ok, msg = self.block(ip)
            except ValueError as e:
                ok, msg = False, str(e)
            if ok:
                ok_n += 1
            else:
                failed.append((ip, msg))
        if failed:
            log.warning("%s: 차단 복원 실패 %d건", self.name, len(failed))
        return ok_n, failed

    def __repr__(self):
        return f"<{type(self).__name__} {self.name}>"


# ---------------------------------------------------------------- dryrun
class DryRunBackend(Backend):
    name = "dryrun"

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._set: set[str] = set()

    def available(self) -> bool:
        return True

    def block(self, ip):
        ip = validate_target(ip)
        self._set.add(ip)
        return True, "[dryrun] 차단 시뮬레이션 (실제 방화벽 변경 없음)"

    def unblock(self, ip):
        ip = validate_target(ip)
        self._set.discard(ip)
        return True, "[dryrun] 해제 시뮬레이션 (실제 방화벽 변경 없음)"

    def list_blocked(self):
        return set(self._set)


# ---------------------------------------------------------------- Windows (netsh advfirewall)
class WindowsBackend(Backend):
    """규칙 이름: 들어오는 쪽 SelS_Block_<ip>, 나가는 쪽 SelS_Block_Out_<ip>.

    이름을 나눠야 block_outbound 를 나중에 켰을 때, 이미 있던 차단에도 나가는 쪽 규칙을 채울 수 있다.
    예전 버전은 두 방향을 같은 이름(SelS_Block_<ip>)으로 만들었다. 그 이름을 지우면 두 방향이 함께 지워지므로
    해제는 예전 규칙에도 그대로 통한다. 예전 규칙이 있는 주소에 나가는 쪽을 새 이름으로 한 번 더 만들 수 있지만
    같은 내용의 차단이 겹칠 뿐이다.
    IPv6 대역은 이름에 '/' 대신 '_' 를 쓴다 (예: SelS_Block_2001:db8:1:2::_64).
    """
    name = "windows"
    persistent = True

    def _rule(self, ip, out: bool = False):
        return f"name={RULE_PREFIX}{'Out_' if out else ''}{ip.replace('/', '_')}"

    def available(self) -> bool:
        return os.name == "nt" and bool(self.which("netsh"))

    def exists(self, ip, out: bool = False) -> bool:
        ip = validate_target(ip)
        rc, _ = self._run(["netsh", "advfirewall", "firewall", "show", "rule", self._rule(ip, out)])
        return rc == 0

    def block(self, ip):
        ip = validate_target(ip)
        todo = [d for d in ((False, True) if self.outbound else (False,)) if not self.exists(ip, d)]
        if not todo:
            return True, f"{self.name}: 이미 차단 규칙이 있습니다"
        done = []
        for d in todo:
            rc, out = self._run(["netsh", "advfirewall", "firewall", "add", "rule", self._rule(ip, d),
                                 f"dir={'out' if d else 'in'}", "action=block", f"remoteip={ip}", "enable=yes"])
            if rc != 0:
                for u in done:  # 이번에 만든 것은 되돌린다 (한쪽만 걸린 채 실패로 끝나지 않게)
                    self._run(["netsh", "advfirewall", "firewall", "delete", "rule", self._rule(ip, u)])
                return self._fail(rc, out)
            done.append(d)
        return True, f"{self.name}: 성공"

    def unblock(self, ip):
        ip = validate_target(ip)
        todo = [d for d in (False, True) if self.exists(ip, d)]
        if not todo:
            return True, f"{self.name}: 차단 규칙이 이미 없습니다"
        for d in todo:
            rc, out = self._run(["netsh", "advfirewall", "firewall", "delete", "rule", self._rule(ip, d)])
            if rc != 0:
                return self._fail(rc, out)
        return True, f"{self.name}: 성공"

    def list_blocked(self):
        rc, out = self._run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"])
        res = set()
        for tok in re.findall(re.escape(RULE_PREFIX) + r"([0-9A-Fa-f:.]+(?:_\d{1,3})?)", out):
            try:
                res.add(validate_target(tok.replace("_", "/")))
            except ValueError:
                pass
        return res


# ---------------------------------------------------------------- nftables
# 집합 이름: 들어오는 쪽(출발지로 비교) / 나가는 쪽(목적지로 비교). 대역(/64)은 interval 집합에 따로 둔다.
NFT_SETS = (
    ("blocked4", "ipv4_addr", "flags timeout;"),
    ("blocked6", "ipv6_addr", "flags timeout;"),
    # auto-merge: 겹치는 대역을 넣어도 nft 가 합쳐서 받는다. 예전 버전이 이미 만든 집합에는 이 표시가 붙지 않으므로,
    # 겹침은 넣기 전에 코드에서도 따로 정리한다 (_add_net).
    ("blocked6net", "ipv6_addr", "flags interval; auto-merge;"),
    ("blocked_out4", "ipv4_addr", "flags timeout;"),
    ("blocked_out6", "ipv6_addr", "flags timeout;"),
    ("blocked_out6net", "ipv6_addr", "flags interval; auto-merge;"),
)
_NFT_IN = (("ip", "saddr", "blocked4"), ("ip6", "saddr", "blocked6"), ("ip6", "saddr", "blocked6net"))
_NFT_OUT = (("ip", "daddr", "blocked_out4"), ("ip6", "daddr", "blocked_out6"), ("ip6", "daddr", "blocked_out6net"))
# 체인 -> (훅, 규칙들). forward 는 컨테이너·가상머신으로 전달되는 연결 (DNAT 뒤에도 출발지는 그대로다)
NFT_CHAINS = {
    "input": ("input", _NFT_IN),
    "forward": ("forward", _NFT_IN + _NFT_OUT),
    "output": ("output", _NFT_OUT),
}


class NftablesBackend(Backend):
    """전용 테이블 `inet sels`: 집합 blocked4/blocked6/blocked6net(+ blocked_out*) 과
    input·forward·output 훅(priority -10) 의 drop 규칙.

    나가는 쪽 집합(blocked_out*)은 block_outbound: true 일 때만 채운다. 해제는 설정과 관계없이 양쪽에서 지운다.
    """
    name = "nftables"
    forward = True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._ready = False
        self._checked = 0.0

    def available(self) -> bool:
        if not _linux() or not self.which("nft"):
            return False
        return self._run(["nft", "list", "tables"])[0] == 0

    def verify(self) -> bool:
        self._checked = 0.0
        return self.ensure()[0]

    @staticmethod
    def _rule_text(rule) -> str:
        fam, direction, set_name = rule
        return f"{fam} {direction} @{set_name} counter drop"

    def ruleset(self, chains=None, extra_rules=()) -> str:
        """테이블·집합·체인 선언. chains 를 주면 그 체인만 새로 만들고, extra_rules [(체인, 규칙)] 는
        이미 있는 체인에 빠진 규칙만 덧붙인다 (예전 버전이 만든 테이블을 그대로 올려 쓰기 위함)."""
        chains = list(NFT_CHAINS) if chains is None else list(chains)
        lines = [f"table inet {NFT_TABLE} {{"]
        for name, typ, flags in NFT_SETS:
            lines.append(f"  set {name} {{ type {typ}; {flags} }}")
        for ch in chains:
            hook, rules = NFT_CHAINS[ch]
            lines.append(f"  chain {ch} {{")
            lines.append(f"    type filter hook {hook} priority -10; policy accept;")
            lines += [f"    {self._rule_text(r)}" for r in rules]
            lines.append("  }")
        lines.append("}")
        lines += [f"add rule inet {NFT_TABLE} {ch} {self._rule_text(r)}" for ch, r in extra_rules]
        return "\n".join(lines) + "\n"

    def ensure(self, force: bool = False) -> tuple[bool, str]:
        """테이블·집합·체인이 있게 한다. 한 번 확인한 뒤에도 VERIFY_EVERY 초마다 다시 본다.
        밖에서 지워졌던 것(nft flush ruleset 등)을 다시 만들었으면 기억해 둔 차단도 다시 건다.
        force=True 는 집합 선언까지 다시 보낸다 (집합만 사라진 경우)."""
        if self._ready and not force and time.monotonic() - self._checked < VERIFY_EVERY:
            return True, ""
        was_ready = self._ready
        new_chains, extra = [], []
        for ch, (_hook, rules) in NFT_CHAINS.items():
            rc, out = self._run(["nft", "list", "chain", "inet", NFT_TABLE, ch])
            if rc != 0:
                new_chains.append(ch)
                continue
            for r in rules:  # 체인은 있는데 규칙이 빠졌으면 그 규칙만 추가 → 중복 없음 (idempotent)
                if not re.search(rf"{r[1]} @{r[2]}\b", out):
                    extra.append((ch, r))
        if new_chains or extra or force:
            script = self.ruleset(new_chains, extra)
            rc, out = self._run(["nft", "-f", "-"], input_text=script)
            if rc != 0:
                # auto-merge 를 모르는 옛 nft 이거나, 표시 없이 만들어진 집합과 선언이 어긋나 거부된 경우:
                # 표시를 빼고 한 번 더 보낸다 (겹치는 대역은 _add_net 이 따로 정리하므로 동작은 같다)
                rc, out = self._run(["nft", "-f", "-"], input_text=script.replace(" auto-merge;", ""))
            if rc != 0:
                self._ready = False
                return self._fail(rc, out)
        self._ready = True
        self._checked = time.monotonic()
        if (was_ready or force) and (new_chains or extra or force) and not self._recovering:
            self._recovering = True
            try:
                self._reapply()
            finally:
                self._recovering = False
        return True, ""

    @staticmethod
    def _set(ip, out: bool = False):
        base = "blocked_out" if out else "blocked"
        if not _is_v6(ip):
            return base + "4"
        return base + ("6net" if _is_net(ip) else "6")

    def _list_set(self, set_name: str) -> tuple[int, str]:
        return self._run(["nft", "list", "set", "inet", NFT_TABLE, set_name])

    def _elements(self, set_name: str) -> set[str]:
        res = set()
        rc, out = self._list_set(set_name)
        if rc != 0:
            return res
        for _lo, _hi, tok in _elem_ranges(out):
            try:
                res.add(validate_target(tok))
            except ValueError:
                pass
        return res

    def _wanted_nets(self, set_name: str, skip: str = "") -> list:
        """이 집합에 들어 있어야 할(기억해 둔) 대역들."""
        if set_name.startswith("blocked_out") and not self.outbound:
            return []
        return [ipaddress.ip_network(t) for t in self._want if _is_net(t) and t != skip]

    def _add_net(self, set_name: str, net: str) -> tuple[int, str, bool]:
        """대역을 interval 집합에 넣는다. 반환 (코드, 출력, 이번에 새로 넣었는가).

        - 이미 같은 대역이나 더 넓은 대역이 있으면 그대로 둔다 (이미 막혀 있다).
        - 더 좁은 대역이 안에 들어 있으면 그것을 빼고 넓은 대역을 넣는다 (한 번의 nft 실행으로).
        - 그래도 'File exists' 가 나오면 실제로 덮여 있는지 다시 읽어 확인한 뒤에만 성공으로 본다.
        """
        lo, hi = _bounds(net)
        rc, out = self._list_set(set_name)
        if rc != 0:
            return rc, out, False
        ranges = _elem_ranges(out)
        if any(a <= lo and hi <= b for a, b, _ in ranges):
            return 0, "", False
        inner = [t for a, b, t in ranges if lo <= a and b <= hi]
        if inner:
            script = (f"delete element inet {NFT_TABLE} {set_name} {{ {', '.join(inner)} }}\n"
                      f"add element inet {NFT_TABLE} {set_name} {{ {net} }}\n")
            rc, out = self._run(["nft", "-f", "-"], input_text=script)
        else:
            rc, out = self._run(["nft", "add", "element", "inet", NFT_TABLE, set_name, "{", net, "}"])
        if rc != 0 and "File exists" in out:
            rc2, out2 = self._list_set(set_name)
            if rc2 == 0 and any(a <= lo and hi <= b for a, b, _ in _elem_ranges(out2)):
                return 0, "", False
        return rc, out, rc == 0

    def _del_net(self, set_name: str, net: str) -> tuple[int, str, bool]:
        """대역을 interval 집합에서 뺀다. 반환 (코드, 출력, 실제로 바꿨는가).

        집합의 원소가 지우려는 대역보다 넓을 수 있다 (더 넓은 차단 안에 들어 있거나, auto-merge 가 이웃한
        대역을 합친 경우). 그때는 그 원소를 빼고, 남아야 할 부분(지우는 대역을 뺀 나머지와, 따로 기억해 둔
        다른 차단)을 같은 nft 실행 안에서 다시 넣는다. 요청한 대역보다 더 많이 풀리는 일은 없다.
        """
        lo, hi = _bounds(net)
        rc, out = self._list_set(set_name)
        if rc != 0:
            if _MISSING_RE.search(out):
                self._lost()
                return 0, "", False
            return rc, out, False
        cover =[(a, b, t) for a, b, t in _elem_ranges(out) if a <= lo and hi <= b]
        if not cover:
            return 0, "", False
        a, b, tok = cover[0]
        wanted = self._wanted_nets(set_name, skip=net)
        for w in wanted:  # 따로 걸어 둔 더 넓은 차단이 이 원소 전체를 덮고 있으면 건드리지 않는다
            if int(w.network_address) <= a and b <= int(w.broadcast_address):
                return 0, "", False
        keep = _range_nets(a, lo - 1) + _range_nets(hi + 1, b)
        keep += [w for w in wanted if a <= int(w.network_address) and int(w.broadcast_address) <= b]
        keep = [str(n) for n in ipaddress.collapse_addresses(keep)]
        if not keep:
            rc, out = self._run(["nft", "delete", "element", "inet", NFT_TABLE, set_name, "{", tok, "}"])
        else:
            script = (f"delete element inet {NFT_TABLE} {set_name} {{ {tok} }}\n"
                      f"add element inet {NFT_TABLE} {set_name} {{ {', '.join(keep)} }}\n")
            rc, out = self._run(["nft", "-f", "-"], input_text=script)
        return rc, out, rc == 0

    def _block_raw(self, ip: str, timeout_s=None) -> tuple:
        """한 번만 거는 차단. 반환 (ok, 메시지, 테이블·집합이 없어서 실패했는가)."""
        net = _is_net(ip)
        # 대역 집합(interval)에는 만료 시간을 붙이지 않는다 (만료는 Responder 가 한다)
        timed = bool(timeout_s) and int(timeout_s) > 0 and not net
        elem = f"{ip} timeout {int(timeout_s)}s" if timed else ip
        dirs = (False, True) if self.outbound else (False,)
        done = []  # 이번에 새로 넣은 (집합) - 뒤 단계가 실패하면 되돌린다
        for out_dir in dirs:
            s = self._set(ip, out_dir)
            if net:
                rc, out, changed = self._add_net(s, ip)
            else:
                # 되돌릴 일이 생길 수 있을 때(단계가 둘 이상)만 원래 있었는지 본다
                had = len(dirs) > 1 and ip in self._elements(s)
                rc, out = self._run(["nft", "add", "element", "inet", NFT_TABLE, s, "{", elem, "}"])
                if rc != 0 and "File exists" in out and ip in self._elements(s):
                    rc, had = 0, True  # 이미 들어 있다
                changed = rc == 0 and not had
            if rc != 0:
                for u in done:
                    if net:
                        self._del_net(u, ip)
                    else:
                        self._run(["nft", "delete", "element", "inet", NFT_TABLE, u, "{", ip, "}"])
                ok, msg = self._fail(rc, out)
                if done:
                    msg += " (앞서 넣은 차단은 되돌림)"
                return ok, msg, bool(_MISSING_RE.search(out))
            if changed:
                done.append(s)
        return True, f"{self.name}: 성공", False

    def block(self, ip, timeout_s: int | None = None):
        ip = validate_target(ip)
        ok, msg = self.ensure()
        if not ok:
            return ok, msg
        ok, msg, missing = self._block_raw(ip, timeout_s)
        if not ok and missing and not self._recovering:
            # 테이블·집합이 밖에서 지워졌다: 다시 만들고(기억해 둔 차단도 다시 걸고) 한 번만 더 시도한다
            log.warning("nftables: 전용 테이블·집합이 사라져 다시 만듭니다: %s", msg[:160])
            self._ready = False
            ok, emsg = self.ensure(force=True)
            if ok:
                ok, msg, _ = self._block_raw(ip, timeout_s)
            else:
                msg = emsg
        if ok:
            self._remember(ip, timeout_s)
        return ok, msg

    def unblock(self, ip):
        ip = validate_target(ip)
        self._want.pop(ip, None)
        changed = False
        for s in (self._set(ip), self._set(ip, True)):
            if _is_net(ip):
                rc, out, did = self._del_net(s, ip)
            else:
                rc, out = self._list_set(s)
                if rc != 0 and _MISSING_RE.search(out):
                    self._lost()
                    rc, did = 0, False
                elif rc != 0:
                    did = False
                    rc = 0  # 읽지 못하면 예전처럼 '없음'으로 본다
                else:
                    did = any(lo == hi and _same_target(tok, ip) for lo, hi, tok in _elem_ranges(out))
                    if did:
                        rc, out = self._run(["nft", "delete", "element", "inet", NFT_TABLE, s, "{", ip, "}"])
            if rc != 0:
                return self._fail(rc, out)
            changed = changed or did
        if not changed:
            return True, f"{self.name}: 차단 목록에 이미 없습니다"
        return True, f"{self.name}: 성공"

    def _lost(self):
        """해제하려는데 집합이 없다: 테이블이 통째로 지워진 것이므로 남은 차단을 다시 건다."""
        if self._ready and not self._recovering:
            log.warning("nftables: 전용 테이블·집합이 사라져 다시 만듭니다")
            self._ready = False
            self.ensure(force=True)

    def list_blocked(self):
        res = set()
        for s in ("blocked4", "blocked6", "blocked6net"):
            rc, out = self._list_set(s)
            if rc != 0:
                continue
            for lo, hi, tok in _elem_ranges(out):
                try:
                    res.add(validate_target(tok))
                except ValueError:
                    # auto-merge 로 합쳐져 /64 보다 넓어진 원소: 기억해 둔 차단 가운데 그 안에 든 것을 돌려준다
                    for t in self._want:
                        if _is_net(t):
                            a, b = _bounds(t)
                            if lo <= a and b <= hi:
                                res.add(t)
        return res


# ---------------------------------------------------------------- iptables / ip6tables
class IptablesBackend(Backend):
    """전용 체인 SELS 을 INPUT 맨 앞에서, SELS_FWD 를 DOCKER-USER(없으면 FORWARD) 맨 앞에서 점프.
    block_outbound: true 면 SELS_OUT 을 OUTPUT 맨 앞에서 점프. -C 로 확인한 뒤에만 -I/-D 한다."""
    name = "iptables"
    forward = True

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._ready: set[str] = set()
        self._fwd: dict[str, bool] = {}
        self._checked: dict[str, float] = {}
        self._made = False

    def available(self) -> bool:
        return _linux() and bool(self.which("iptables"))

    @staticmethod
    def _bin(ip):
        return "ip6tables" if _is_v6(ip) else "iptables"

    def verify(self) -> bool:
        ok = True
        for b in sorted(self._ready):
            self._checked[b] = 0.0
            ok = self.ensure(b)[0] and ok
        return ok

    def _ensure_chain(self, binary: str, chain: str, parent: str) -> tuple[bool, str]:
        if self._run([binary, "-w", "-n", "-L", chain])[0] != 0:
            rc, out = self._run([binary, "-w", "-N", chain])
            if rc != 0:
                return self._fail(rc, out)
            self._made = True
        if self._run([binary, "-w", "-C", parent, "-j", chain])[0] != 0:
            rc, out = self._run([binary, "-w", "-I", parent, "1", "-j", chain])
            if rc != 0:
                return self._fail(rc, out)
            self._made = True
        return True, ""

    def ensure(self, binary: str, force: bool = False) -> tuple[bool, str]:
        """전용 체인과 점프가 있게 한다. 한 번 확인한 뒤에도 VERIFY_EVERY 초마다 다시 본다.
        밖에서 지워졌던 것(firewalld reload, iptables -F 등)을 다시 만들었으면 기억해 둔 차단도 다시 건다."""
        if binary in self._ready and not force and time.monotonic() - self._checked.get(binary, 0.0) < VERIFY_EVERY:
            return True, ""
        was_ready = binary in self._ready
        self._made = False
        ok, msg = self._ensure_once(binary)
        if not ok:
            self._ready.discard(binary)
            return ok, msg
        self._ready.add(binary)
        self._checked[binary] = time.monotonic()
        if (was_ready or force) and self._made and not self._recovering:
            self._recovering = True
            try:
                self._reapply(lambda t: self._bin(t) == binary)
            finally:
                self._recovering = False
        return True, ""

    def _ensure_once(self, binary: str) -> tuple[bool, str]:
        ok, msg = self._ensure_chain(binary, IPT_CHAIN, "INPUT")
        if not ok:
            return ok, msg
        # 전달 경로: Docker 는 FORWARD 맨 앞에서 DOCKER-USER 로 보내므로, 있으면 그 안에 건다
        parent = "DOCKER-USER" if self._run([binary, "-w", "-n", "-L", "DOCKER-USER"])[0] == 0 else "FORWARD"
        ok, msg = self._ensure_chain(binary, IPT_FWD, parent)
        self._fwd[binary] = ok
        if not ok:  # 들어오는 연결 차단까지 포기하지는 않는다
            self._warn_once("fwd-" + binary, "%s: 전달 경로(%s) 차단 체인을 만들지 못했습니다. 컨테이너로 가는 연결은 "
                            "막지 못합니다: %s", binary, parent, msg)
        if self.outbound:
            ok, msg = self._ensure_chain(binary, IPT_OUT, "OUTPUT")
            if not ok:
                return False, f"{msg} (나가는 연결 차단 체인을 만들지 못함)"
        return True, ""

    @staticmethod
    def _spec(ip, flag: str = "-s"):
        return [flag, ip, "-m", "comment", "--comment", COMMENT, "-j", "DROP"]

    def _rules(self, binary: str, ip: str, everything: bool = False) -> list:
        """(체인, 규칙) 목록. everything=True 면 설정과 관계없이 있을 수 있는 모든 규칙 (해제용)."""
        rules = [(IPT_CHAIN, self._spec(ip))]
        if everything or self._fwd.get(binary):
            rules.append((IPT_FWD, self._spec(ip)))
            if everything or self.outbound:
                rules.append((IPT_FWD, self._spec(ip, "-d")))
        if everything or self.outbound:
            rules.append((IPT_OUT, self._spec(ip, "-d")))
        return rules

    def _block_raw(self, ip: str, timeout_s=None) -> tuple:
        """한 번만 거는 차단. 반환 (ok, 메시지, 체인이 없어서 실패했는가)."""
        b = self._bin(ip)
        added = []
        for chain, spec in self._rules(b, ip):
            if self._run([b, "-w", "-C", chain, *spec])[0] == 0:
                continue
            rc, out = self._run([b, "-w", "-I", chain, "1", *spec])
            if rc != 0:
                for ch, sp in added:  # 이번에 넣은 규칙은 되돌린다 (한쪽만 걸린 채 실패로 끝나지 않게)
                    self._run([b, "-w", "-D", ch, *sp])
                ok, msg = self._fail(rc, out)
                if added:
                    msg += " (앞서 넣은 차단은 되돌림)"
                return ok, msg, bool(_MISSING_RE.search(out))
            added.append((chain, spec))
        return True, (f"{self.name}: 성공" if added else f"{self.name}: 이미 차단 규칙이 있습니다"), False

    def block(self, ip):
        ip = validate_target(ip)
        b = self._bin(ip)
        ok, msg = self.ensure(b)
        if not ok:
            return ok, msg
        ok, msg, missing = self._block_raw(ip)
        if not ok and missing and not self._recovering:
            # 체인이 밖에서 지워졌다: 다시 만들고(기억해 둔 차단도 다시 걸고) 한 번만 더 시도한다
            log.warning("%s: 전용 체인이 사라져 다시 만듭니다: %s", b, msg[:160])
            ok, emsg = self.ensure(b, force=True)
            if ok:
                ok, msg, _ = self._block_raw(ip)
            else:
                msg = emsg
        if ok:
            self._remember(ip)
        return ok, msg

    def unblock(self, ip):
        ip = validate_target(ip)
        self._want.pop(ip, None)
        b = self._bin(ip)
        # 전용 체인이 밖에서 지워졌을 수 있다 (firewalld reload, iptables -F/-X 등). 이 프로세스가 체인을 만든 적이
        # 있거나 남은 차단이 있으면 체인·점프를 지금 다시 확인한다. 사라졌으면 ensure 가 다시 만들고 남은 차단을
        # 다시 건다 (지금 푸는 대상은 위에서 이미 뺐으므로 다시 걸리지 않는다). 확인이 실패해도 해제는 계속한다.
        if b in self._ready or any(self._bin(t) == b for t in self._want):
            self._checked[b] = 0.0
            ok, msg = self.ensure(b)
            if not ok:
                log.warning("%s: 해제 전에 전용 체인을 확인하지 못했습니다: %s", b, msg[:160])
            self._want.pop(ip, None)  # on_reset 이 이 대상을 다시 걸었을 수 있다 (아래에서 지운다)
        removed = 0
        for chain, spec in self._rules(b, ip, everything=True):
            for _ in range(10):  # 중복 규칙이 있어도 모두 지운다
                if self._run([b, "-w", "-C", chain, *spec])[0] != 0:
                    break  # 규칙이 없거나 체인이 없다: 이미 풀려 있다
                rc, out = self._run([b, "-w", "-D", chain, *spec])
                if rc != 0:
                    if _MISSING_RE.search(out):
                        break  # 확인과 삭제 사이에 체인이 사라졌다: 이미 풀려 있다
                    return self._fail(rc, out)
                removed += 1
        return True, f"{self.name}: 성공" if removed else f"{self.name}: 차단 규칙이 이미 없습니다"

    def list_blocked(self):
        res = set()
        for b in ("iptables", "ip6tables"):
            rc, out = self._run([b, "-w", "-S", IPT_CHAIN])
            if rc != 0:
                continue
            for line in out.splitlines():
                m = re.search(r"-s (\S+)", line)
                if m and "DROP" in line:
                    res |= _ips_in(m.group(1))
        return res


# ---------------------------------------------------------------- UFW
class UfwBackend(Backend):
    """`ufw deny from <ip>` (들어오는 연결), block_outbound: true 면 `ufw deny out to <ip>` 도 넣는다.
    ufw 규칙은 Docker 가 만든 전달 규칙보다 뒤에 있어 컨테이너로 가는 연결은 막지 못한다 (경고를 남김)."""
    name = "ufw"
    persistent = True

    def available(self) -> bool:
        if not _linux() or not self.which("ufw"):
            return False
        rc, out = self._run(["ufw", "status"])
        return rc == 0 and bool(re.search(r"Status:\s*active\b", out))

    def _listed(self) -> tuple[set, set]:
        """(들어오는 쪽 차단, 나가는 쪽 차단)"""
        rc, out = self._run(["ufw", "status"])
        ins, outs = set(), set()
        if rc != 0:
            return ins, outs
        for line in out.splitlines():
            if "DENY" in line and f"# {COMMENT}" in line:
                found = _ips_in(line.split("#", 1)[0].replace("(v6)", ""))
                if re.search(r"\bDENY\s+OUT\b", line):
                    outs |= found
                else:
                    ins |= found
        return ins, outs

    def _first_v6_pos(self) -> int:
        """`ufw status numbered` 에서 첫 IPv6 규칙의 번호. 없거나 알 수 없으면 0.
        ufw 는 IPv4 규칙을 앞에, IPv6 규칙을 뒤에 모아 두므로 IPv6 규칙은 이 번호 자리에만 끼워 넣을 수 있다."""
        rc, out = self._run(["ufw", "status", "numbered"])
        if rc != 0:
            return 0
        for line in out.splitlines():
            m = re.match(r"\s*\[\s*(\d+)\]", line)
            if m and "(v6)" in line:
                return int(m.group(1))
        return 0

    def _add(self, ip: str, rule: list[str]) -> tuple[int, str]:
        """차단 규칙을 되도록 맨 앞에 넣는다.

        1) `ufw prepend` (0.36 이상). 규칙이 하나도 없어도, IPv6 여도 된다.
        2) prepend 가 없는 옛 ufw: `ufw insert <번호>`. IPv4 는 1번, IPv6 는 첫 IPv6 규칙의 번호.
           (IPv6 에 1번을 주면 위치 오류가 난다. IPv6 규칙이 아직 없으면 이 단계는 건너뛴다.)
        3) 규칙이 하나도 없거나 insert 가 실패하면 그냥 `ufw deny …` 로 덧붙인다.
        """
        rc, out = self._run(["ufw", "prepend", *rule, "comment", COMMENT])
        if rc == 0:
            return rc, out
        pos = self._first_v6_pos() if _is_v6(ip) else 1
        if pos:
            rc, out = self._run(["ufw", "insert", str(pos), *rule, "comment", COMMENT])
            if rc == 0:
                return rc, out
        rc, out = self._run(["ufw", *rule, "comment", COMMENT])
        if rc == 0:
            self._warn_once("append", "ufw: 차단 규칙을 맨 앞에 넣지 못해 맨 뒤에 덧붙였습니다. 같은 주소를 허용하는 "
                            "규칙이 앞에 있으면 그 규칙이 먼저 적용됩니다 (`ufw status numbered` 로 순서 확인).")
        return rc, out

    def block(self, ip):
        ip = validate_target(ip)
        self._warn_no_forward()
        ins, outs = self._listed()
        todo = [] if ip in ins else [["deny", "from", ip]]
        if self.outbound and ip not in outs:
            todo.append(["deny", "out", "to", ip])
        if not todo:
            return True, f"{self.name}: 이미 차단 규칙이 있습니다"
        done = []
        for rule in todo:
            rc, out = self._add(ip, rule)
            if rc != 0:
                for u in done:  # 이번에 넣은 규칙은 되돌린다 (한쪽만 걸린 채 실패로 끝나지 않게)
                    self._run(["ufw", "delete", *u])
                ok, msg = self._fail(rc, out)
                return ok, msg + (" (앞서 넣은 차단은 되돌림)" if done else "")
            done.append(rule)
        return True, f"{self.name}: 성공"

    def unblock(self, ip):
        ip = validate_target(ip)
        ins, outs = self._listed()
        todo = ([["deny", "from", ip]] if ip in ins else []) + ([["deny", "out", "to", ip]] if ip in outs else [])
        if not todo:
            return True, f"{self.name}: 차단 규칙이 이미 없습니다"
        for rule in todo:
            rc, out = self._run(["ufw", "delete", *rule])
            if rc != 0:
                return self._fail(rc, out)
        return True, f"{self.name}: 성공"

    def list_blocked(self):
        return self._listed()[0]


# ---------------------------------------------------------------- firewalld
_ZONE_RE = re.compile(r"^[A-Za-z0-9_\-]{1,32}$")


class FirewalldBackend(Backend):
    """rich rule `rule family=... source address=<ip> drop` 을 런타임과 --permanent 양쪽에 넣는다.

    영역(zone)의 rich rule 은 들어오는 연결만 본다. block_outbound: true 면 direct 규칙
    (`--direct --add-rule ipv4|ipv6 filter OUTPUT 0 -d <ip> -j DROP`)을 함께 넣는다.
    컨테이너로 전달되는 연결은 막지 못한다 (경고를 남김).
    """
    name = "firewalld"
    persistent = True

    def available(self) -> bool:
        if not _linux() or not self.which("firewall-cmd"):
            return False
        rc, out = self._run(["firewall-cmd", "--state"])
        return rc == 0 and "running" in out and "not running" not in out

    def _zone(self) -> list[str]:
        z = self.opts.get("zone")
        if z and _ZONE_RE.match(str(z)):
            return [f"--zone={z}"]
        return []

    @staticmethod
    def rich(ip) -> str:
        fam = "ipv6" if _is_v6(ip) else "ipv4"
        return f'rule family="{fam}" source address="{ip}" drop'

    @staticmethod
    def direct(ip) -> list[str]:
        return ["ipv6" if _is_v6(ip) else "ipv4", "filter", "OUTPUT", "0", "-d", ip, "-j", "DROP"]

    def _apply(self, ip, verb: str) -> tuple[bool, str]:
        """verb: add | remove. 런타임, 영구 설정 각각 query 로 상태를 확인한 뒤 바꾼다.
        이번에 바꾼 곳은 self._last_rich 에 남긴다 (뒤 단계가 실패했을 때 되돌리는 데 쓴다)."""
        r = self.rich(ip)
        changed = self._last_rich = []
        for perm in ([], ["--permanent"]):
            base = ["firewall-cmd", *perm, *self._zone()]
            present = self._run([*base, f"--query-rich-rule={r}"])[0] == 0
            if (verb == "add") == present:
                continue
            rc, out = self._run([*base, f"--{verb}-rich-rule={r}"])
            if rc != 0:
                if verb == "add":
                    self._undo_rich(r, changed)
                return self._fail(rc, out)
            changed.append(perm)
        if not changed:
            return True, f"{self.name}: 이미 {'차단' if verb == 'add' else '해제'}되어 있습니다"
        return True, f"{self.name}: 성공"

    def _undo_rich(self, r: str, perms):
        for perm in list(perms):
            self._run(["firewall-cmd", *perm, *self._zone(), f"--remove-rich-rule={r}"])
        del perms[:]

    def _apply_out(self, ip, verb: str) -> tuple[bool, str, bool]:
        """나가는 연결용 direct 규칙. 반환 (ok, 메시지, 바뀌었는가). 넣다가 실패하면 이번에 넣은 것은 되돌린다."""
        args = self.direct(ip)
        changed = []
        for perm in ([], ["--permanent"]):
            base = ["firewall-cmd", *perm, "--direct"]
            present = self._run([*base, "--query-rule", *args])[0] == 0
            if (verb == "add") == present:
                continue
            rc, out = self._run([*base, f"--{verb}-rule", *args])
            if rc != 0:
                if verb == "add":
                    for p in changed:
                        self._run(["firewall-cmd", *p, "--direct", "--remove-rule", *args])
                    changed = []
                ok, msg = self._fail(rc, out)
                return ok, msg, bool(changed)
            changed.append(perm)
        return True, "", bool(changed)

    def block(self, ip):
        ip = validate_target(ip)
        self._warn_no_forward()
        ok, msg = self._apply(ip, "add")
        if not ok or not self.outbound:
            return ok, msg
        rich_added = self._last_rich
        ok, omsg, changed = self._apply_out(ip, "add")
        if not ok:
            # 이번에 넣은 들어오는 쪽 차단은 되돌린다. 원래 있던 것은 그대로 둔다.
            undone = bool(rich_added)
            self._undo_rich(self.rich(ip), rich_added)
            state = "이번에 넣은 들어오는 연결 차단은 되돌림" if undone else "원래 있던 들어오는 연결 차단은 그대로"
            log.warning("firewalld: %s 로 나가는 연결 차단(direct 규칙)을 넣지 못했습니다 (%s): %s", ip, state, omsg)
            return False, f"{omsg} (나가는 연결 차단 실패, {state})"
        return True, f"{self.name}: 성공" if changed else msg

    def unblock(self, ip):
        ip = validate_target(ip)
        ok, msg = self._apply(ip, "remove")
        if not ok:
            return ok, msg
        ok, omsg, changed = self._apply_out(ip, "remove")  # 설정과 관계없이 남은 규칙이 있으면 지운다
        if not ok:
            return False, omsg
        return True, f"{self.name}: 성공" if changed else msg

    def list_blocked(self):
        rc, out = self._run(["firewall-cmd", *self._zone(), "--list-rich-rules"])
        res = set()
        if rc == 0:
            for line in out.splitlines():
                m = re.search(r'source address="([^"]+)"', line)
                if m and line.rstrip().endswith("drop"):
                    res |= _ips_in(m.group(1))
        return res


BACKENDS = {"windows": WindowsBackend, "nftables": NftablesBackend, "iptables": IptablesBackend,
            "ufw": UfwBackend, "firewalld": FirewalldBackend, "dryrun": DryRunBackend}
ALIASES = {"nft": "nftables", "netsh": "windows", "none": "dryrun"}
LINUX_ORDER = ["nftables", "firewalld", "ufw", "iptables"]


def detect(runner=subprocess.run, which=shutil.which, is_windows: bool | None = None, **opts) -> Backend:
    """자동 선택. Windows → netsh, 리눅스 → nft → firewalld(실행 중) → ufw(활성) → iptables → dryrun."""
    is_windows = (os.name == "nt") if is_windows is None else is_windows
    if is_windows:
        b = WindowsBackend(runner, which, **opts)
        if which("netsh"):
            return b
        return DryRunBackend(runner, which, **opts)
    for name in LINUX_ORDER:
        b = BACKENDS[name](runner, which, **opts)
        try:
            if b.available():
                return b
        except Exception as e:  # noqa: BLE001
            log.debug("%s 확인 실패: %s", name, e)
    log.warning("사용 가능한 방화벽을 찾지 못해 dryrun(시뮬레이션)으로 동작합니다")
    return DryRunBackend(runner, which, **opts)


def get_backend(name: str = "auto", runner=subprocess.run, which=shutil.which, is_windows: bool | None = None,
                **opts) -> Backend:
    """name: auto | windows | nftables | iptables | ufw | firewalld | dryrun"""
    n = str(name or "auto").strip().lower()
    n = ALIASES.get(n, n)
    if n == "auto":
        return detect(runner, which, is_windows, **opts)
    if n not in BACKENDS:
        raise ValueError(f"알 수 없는 방화벽 백엔드: {name} (auto/windows/nftables/iptables/ufw/firewalld/dryrun)")
    b = BACKENDS[n](runner, which, **opts)
    if n != "dryrun":
        try:
            if not b.available():
                log.warning("방화벽 백엔드 %s 를 이 시스템에서 사용할 수 없을 수 있습니다 (명령 없음/비활성/권한 부족)", n)
        except Exception:  # noqa: BLE001
            pass
    return b
