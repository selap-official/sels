"""컨테이너(Docker) 감시.

- 수집: `docker events` 를 따라 읽고, 시작된 컨테이너는 `docker inspect` 로 권한·마운트 정보를 덧붙인다.
  (이 서버의 Docker 는 start_docker_collector, 원격 서버는 에이전트의 "docker" 소스가 같은 형식으로 보낸다)
- 해석: parse_line() -> Event(source="container")
- 탐지: ContainerDetector - 특권 컨테이너, 호스트 민감 경로 마운트(docker.sock, /, /etc ...),
  위험 권한(CAP_SYS_ADMIN 등)·호스트 PID 공유, 루트 셸 접속(docker exec -it ... bash), 채굴 프로그램 이미지/명령.

전송 형식(한 줄 JSON): {"event": <docker events 의 JSON>, "inspect": <요약 또는 null>}
docker events 원본 JSON 한 줄도 그대로 받을 수 있다.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import threading

from .models import Alert, Event

log = logging.getLogger("sels.containers")

DOCKER_ACTIONS = ("create", "start", "exec_start", "exec_create", "kill", "die", "oom", "destroy", "update")
SHELLS = {"sh", "bash", "ash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox"}
SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
           "/var/run/containerd/containerd.sock", "/run/crio/crio.sock", "/var/run/crio/crio.sock")
# 호스트의 이 경로를 컨테이너에 연결하면 컨테이너 안에서 호스트를 장악할 수 있다
SENSITIVE_PREFIX = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/lib/docker", "/var/lib/kubelet",
                    "/home", "/usr", "/bin", "/sbin", "/lib")
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "NET_ADMIN",
                  "BPF", "SYS_BOOT"}
MINER = re.compile(r"xmrig|xmr-stak|minerd|cpuminer|cgminer|bfgminer|ethminer|nbminer|lolminer|t-rex|teamredminer|"
                   r"phoenixminer|nanominer|gminer|srbminer|nicehash|kinsing|kdevtmpfsi|coinhive|monero|"
                   r"stratum\+(?:tcp|ssl)://|cryptonight|randomx", re.I)


# ---------------------------------------------------------------- 수집 데이터 정리
def inspect_summary(d) -> dict:
    """docker inspect 결과에서 탐지에 필요한 값만 남긴다 (에이전트의 docker_inspect_summary 와 같은 형식)."""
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
            mounts.append({"src": parts[0][:300], "dst": parts[1][:300],
                           "rw": not (len(parts) > 2 and "ro" in parts[2])})
    return {"name": str(d.get("Name") or "").lstrip("/")[:200], "image": str(conf.get("Image") or "")[:300],
            "privileged": bool(hc.get("Privileged")), "cap_add": [str(c) for c in (hc.get("CapAdd") or [])][:40],
            "pid_host": str(hc.get("PidMode") or "") == "host", "net_host": str(hc.get("NetworkMode") or "") == "host",
            "user": str(conf.get("User") or "")[:100], "mounts": mounts[:50]}


def _norm_path(p: str) -> str:
    p = re.sub(r"/+", "/", str(p or "").strip())
    return p.rstrip("/") or "/"


def _exec_cmd(action: str) -> str:
    return action.split(":", 1)[1].strip() if ":" in action else ""


def is_interactive_shell(cmd: str) -> bool:
    """`bash`, `/bin/sh`, `sh -i`, `bash -l` 처럼 사람이 들어가는 셸이면 True (`sh -c ...` 는 아님)."""
    parts = str(cmd or "").split()
    if not parts:
        return False
    prog = parts[0].rsplit("/", 1)[-1].lower()
    if prog not in SHELLS:
        return False
    if prog == "busybox":
        if len(parts) < 2 or parts[1].rsplit("/", 1)[-1] not in SHELLS:
            return False
        parts = parts[1:]
    return "-c" not in parts[1:]


def _is_root(user: str) -> bool:
    u = str(user or "").split(":")[0].strip()
    return u in ("", "0", "root")


# ---------------------------------------------------------------- 해석
def parse_line(line: str, host: str | None = None) -> Event | None:
    try:
        d = json.loads(line)
    except (TypeError, ValueError):
        return None
    if not isinstance(d, dict):
        return None
    raw, insp = (d.get("event"), d.get("inspect")) if "event" in d else (d, None)
    if not isinstance(raw, dict):
        return None
    if (raw.get("Type") or "container") != "container":
        return None
    action = str(raw.get("Action") or raw.get("status") or "")
    verb = action.split(":")[0].strip()
    if not verb:
        return None
    actor = raw.get("Actor") or {}
    attrs = actor.get("Attributes") or {}
    insp = insp if isinstance(insp, dict) else {}
    cid = str(actor.get("ID") or raw.get("id") or "")[:80]
    name = str(attrs.get("name") or insp.get("name") or cid[:12])
    image = str(attrs.get("image") or insp.get("image") or raw.get("from") or "")
    f = {"action": verb, "container_id": cid, "container": name, "image": image,
         "privileged": bool(insp.get("privileged")), "cap_add": list(insp.get("cap_add") or []),
         "pid_host": bool(insp.get("pid_host")), "net_host": bool(insp.get("net_host")),
         "container_user": str(insp.get("user") or ""), "inspected": bool(insp),
         "mounts": [m for m in (insp.get("mounts") or []) if isinstance(m, dict)]}
    cmd = _exec_cmd(action) if verb.startswith("exec_") else ""
    if cmd:
        f["exec_cmd"] = cmd[:2000]
    if "exitCode" in attrs:
        f["exit_code"] = str(attrs["exitCode"])
    extra = []
    if f["privileged"]:
        extra.append("privileged")
    if f["mounts"]:
        extra.append("mounts=" + ",".join(f"{m.get('src')}:{m.get('dst')}" for m in f["mounts"][:5]))
    msg = f"container {verb} {name} ({image})" + (f" cmd={cmd[:200]}" if cmd else "") + \
          (" " + " ".join(extra) if extra else "")
    ts = raw.get("time")
    ev = Event(source="container", host=host or "localhost", message=msg, raw=line[:8000],
               user=f["container_user"] or None, fields=f)
    if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
        ev.ts = float(ts)
    return ev


# ---------------------------------------------------------------- 탐지
class ContainerDetector:
    """엔진 플러그인: Event(source="container") 를 보고 위험한 컨테이너 사용을 경보한다."""

    def _alert(self, ev: Event, rule: str, title: str, sev: int, mitre: str, desc: str) -> Alert:
        f = ev.fields
        return Alert(rule_id=f"container.{rule}", title=title, severity=sev, category="container",
                     mitre=mitre, src_ip=None, user=ev.user, host=ev.host, source="container",
                     description=f"{desc} (컨테이너 {f.get('container')}, 이미지 {f.get('image') or '-'})",
                     samples=[ev.raw[:2000]], block=False)

    def process(self, ev: Event) -> list[Alert]:
        if ev.source != "container":
            return []
        f = ev.fields or {}
        action = f.get("action")
        out: list[Alert] = []
        if action == "start":
            if f.get("privileged"):
                out.append(self._alert(ev, "privileged", "특권(privileged) 컨테이너 실행", 3, "T1611",
                                       "--privileged 컨테이너는 호스트 장치·커널에 거의 제한 없이 접근할 수 있습니다"))
            caps = {str(c).upper().replace("CAP_", "") for c in f.get("cap_add") or []}
            bad = sorted(caps & DANGEROUS_CAPS)
            if bad and not f.get("privileged"):
                out.append(self._alert(ev, "dangerous_caps", "위험한 커널 권한을 가진 컨테이너 실행", 3, "T1611",
                                       "추가된 권한: " + ", ".join(bad)))
            if f.get("pid_host"):
                out.append(self._alert(ev, "host_pid", "호스트 프로세스 공간을 공유하는 컨테이너", 2, "T1611",
                                       "--pid=host 컨테이너는 호스트의 모든 프로세스를 보고 조작할 수 있습니다"))
            for m in f.get("mounts") or []:
                src = _norm_path(m.get("src"))
                if src in SOCKETS:
                    out.append(self._alert(ev, "docker_socket", "컨테이너에 Docker 제어 소켓 연결", 4, "T1611",
                                           f"{src} 를 가진 컨테이너는 호스트에서 root 컨테이너를 새로 띄울 수 있습니다"))
                elif src == "/":
                    out.append(self._alert(ev, "host_root_mount", "호스트 루트(/) 전체를 컨테이너에 연결", 4, "T1611",
                                           f"호스트 / 가 컨테이너의 {m.get('dst')} 에 {'쓰기 가능' if m.get('rw') else '읽기 전용'}으로 연결"))
                elif any(src == p or src.startswith(p + "/") for p in SENSITIVE_PREFIX):
                    out.append(self._alert(ev, "sensitive_mount", "호스트 민감 경로를 컨테이너에 연결", 3, "T1611",
                                           f"호스트 {src} -> 컨테이너 {m.get('dst')} "
                                           f"({'쓰기 가능' if m.get('rw') else '읽기 전용'})"))
        if action == "exec_start" and is_interactive_shell(f.get("exec_cmd", "")):
            if _is_root(f.get("container_user", "")):
                out.append(self._alert(ev, "root_shell", "컨테이너 root 셸 접속", 3, "T1609",
                                       f"docker exec 로 root 셸을 열었습니다: {f.get('exec_cmd')}"))
        text = " ".join([str(f.get("image") or ""), str(f.get("exec_cmd") or ""), str(f.get("container") or "")])
        if action in ("start", "create", "exec_start") and MINER.search(text):
            out.append(self._alert(ev, "miner", "암호화폐 채굴 의심 컨테이너", 4, "T1496",
                                   f"이미지/명령에 채굴 프로그램 흔적: {MINER.search(text).group(0)}"))
        return out


def ensure_detector(engine) -> ContainerDetector | None:
    """엔진에 ContainerDetector 를 한 번만 붙인다 (여러 곳에서 불러도 안전)."""
    dets = getattr(engine, "extra_detectors", None)
    if dets is None or not hasattr(engine, "add_detector"):
        return None
    for d in dets:
        if isinstance(d, ContainerDetector):
            return d
    det = ContainerDetector()
    engine.add_detector(det)
    return det


# ---------------------------------------------------------------- 이 서버의 Docker 수집
class DockerCollector(threading.Thread):
    def __init__(self, cfg_source: dict, engine, popen=None, run=None, which=shutil.which):
        super().__init__(name="docker-events", daemon=True)
        self.cfg = cfg_source or {}
        self.engine = engine
        self.popen = popen or subprocess.Popen
        self.run_argv = run or (lambda argv: subprocess.run(argv, capture_output=True, timeout=30, shell=False))
        self.which = which
        self.host = self.cfg.get("host") or None
        self.docker = self.cfg.get("docker_bin") or "docker"
        self.cache: dict = {}
        self.since: int | None = None
        self.stopped = threading.Event()

    def inspect(self, cid: str) -> dict:
        if cid in self.cache:
            return self.cache[cid]
        try:
            p = self.run_argv([self.docker, "inspect", "--type", "container", cid])
            info = inspect_summary(json.loads((p.stdout or b"[]").decode("utf-8", "replace") or "[]"))
        except Exception as e:  # noqa: BLE001
            log.debug("docker inspect 실패 %s: %s", cid, e)
            info = {}
        if len(self.cache) > 500:
            self.cache.clear()
        self.cache[cid] = info
        return info

    def handle_line(self, line) -> Event | None:
        try:
            raw = json.loads(line.decode("utf-8", "replace") if isinstance(line, bytes) else line)
        except ValueError:
            return None
        if not isinstance(raw, dict) or (raw.get("Type") or "container") != "container":
            return None
        if isinstance(raw.get("time"), int):
            self.since = raw["time"] + 1
        action = str(raw.get("Action") or raw.get("status") or "")
        if action.split(":")[0].strip() not in DOCKER_ACTIONS:
            return None
        cid = str((raw.get("Actor") or {}).get("ID") or raw.get("id") or "")
        if not cid:
            return None
        insp = self.inspect(cid) if action in ("start", "create") or action.startswith("exec_") else None
        if action == "destroy":
            self.cache.pop(cid, None)
        ev = parse_line(json.dumps({"event": raw, "inspect": insp}, ensure_ascii=False), self.host)
        if ev is not None:
            self.engine.ingest_event(ev)
        return ev

    def argv(self) -> list:
        a = [self.docker, "events", "--format", "{{json .}}", "--filter", "type=container"]
        if self.since:
            a += ["--since", str(self.since)]
        return a

    def run(self):
        if not self.which(self.docker):
            log.warning("docker 명령을 찾지 못해 컨테이너 이벤트 수집을 하지 않습니다")
            return
        backoff = 5
        while not self.stopped.is_set():
            try:
                p = self.popen(self.argv(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
                for line in p.stdout:
                    self.handle_line(line)
                    backoff = 5
                p.wait()
            except Exception as e:  # noqa: BLE001
                log.warning("docker events 수집 오류: %s", e)
            self.stopped.wait(backoff)
            backoff = min(backoff * 2, 300)

    def stop(self):
        self.stopped.set()


def start_docker_collector(cfg_source: dict, engine, **kw) -> DockerCollector:
    """sources 의 {"type": "docker"} 항목으로 수집을 시작하고 스레드를 돌려준다. 탐지기도 함께 붙인다."""
    ensure_detector(engine)
    t = DockerCollector(cfg_source, engine, **kw)
    t.start()
    return t
