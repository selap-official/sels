"""파일 무결성 감시 (FIM, File Integrity Monitoring).

지정한 파일/폴더의 해시(sha256)·크기·수정 시각·권한·소유자를 기준선(baseline)으로 저장해 두고
주기적으로 다시 검사해 추가/변경/삭제를 경보로 올린다.

- 첫 검사는 기준선만 만들고 경보를 내지 않는다.
- 크기·수정 시각(리눅스는 상태 변경 시각 ctime 도)이 그대로면 이전 해시를 재사용한다
  (always_hash: true 로 매번 해시 가능). 프로그램을 다시 시작한 뒤 첫 검사는 리눅스에서 전부 다시 해시한다.
- max_size 보다 큰 파일이나 읽을 수 없는 파일은 해시하지 않고 크기/수정 시각으로 비교한다. 해시는 1MB 단위로 읽는다.
- 일반 파일만 연다. 이름 있는 파이프(FIFO)·소켓·장치 파일은 열지 않고 종류만 기록한다 (열면 검사가 멈출 수 있다).
- 웹 루트 안의 스크립트 파일(.php/.jsp/.aspx …)에는 exclude 가 적용되지 않는다 (.git 폴더에 숨긴 웹셸도 잡기 위해).
  웹 루트에서 빼야 하는 스크립트 경로는 webroot_exclude 에 따로 적는다.
- 한 번의 검사에서 변경이 max_alerts_per_scan 개를 넘으면 요약 경보 1건만 올린다.
- 파일 수가 max_files 를 넘어 일부를 감시하지 못하면 경보 1건으로 알린다.
"""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import logging
import os
import socket
import stat
import threading
import time

from .models import Alert

log = logging.getLogger("sels.fim")

DEFAULT_PATHS_LINUX = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
    "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
    "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/etc/hosts", "/etc/ld.so.preload", "/etc/pam.d", "/etc/profile", "/etc/profile.d", "/etc/rc.local",
    "/root/.ssh", "/root/.bashrc", "/home/*/.ssh/authorized_keys",
    "/usr/local/bin", "/usr/local/sbin",
    "/var/www",
]
DEFAULT_PATHS_WINDOWS = [
    r"C:\Windows\System32\drivers\etc\hosts",
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp",
    r"C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    r"C:\Windows\System32\GroupPolicy\Machine\Scripts",
    r"C:\Windows\System32\Tasks",
    r"C:\inetpub\wwwroot",
]
# 경로는 소문자 + '/' 구분자로 정규화한 뒤 fnmatch 로 비교한다 ('*' 는 '/' 도 포함).
DEFAULT_CRITICAL = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
    "*/.ssh/authorized_keys*", "/etc/crontab", "/etc/cron.*/*", "/var/spool/cron/*",
    "/etc/systemd/system/*", "/lib/systemd/system/*", "/usr/lib/systemd/system/*",
    "/etc/ld.so.preload", "/etc/ssh/sshd_config*", "/etc/pam.d/*", "/etc/hosts", "/etc/rc.local",
    "/var/www/*", "/srv/www/*", "/usr/share/nginx/html/*",
    "c:/windows/system32/drivers/etc/hosts", "*/start menu/programs/startup/*",
    "c:/windows/system32/tasks/*", "c:/windows/system32/grouppolicy/*", "c:/inetpub/wwwroot/*",
]
DEFAULT_WEBROOTS = ["/var/www/*", "/srv/www/*", "/usr/share/nginx/html/*", "c:/inetpub/wwwroot/*"]
WEBSHELL_EXT = ("*.php", "*.php5", "*.phtml", "*.jsp", "*.jspx", "*.asp", "*.aspx", "*.ashx", "*.cgi")
DEFAULT_EXCLUDE = ["*.swp", "*.tmp", "*~", "*/.git/*", "*/__pycache__/*", "*.log"]

CHUNK = 1024 * 1024
KIND_KO = {"added": "추가", "modified": "변경", "deleted": "삭제"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS fim_baseline(
  path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER, mtime REAL, mode INTEGER, uid INTEGER, gid INTEGER,
  ts REAL);
CREATE TABLE IF NOT EXISTS fim_changes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, path TEXT, severity INTEGER,
  detail TEXT, old TEXT, new TEXT);
CREATE INDEX IF NOT EXISTS idx_fim_changes_ts ON fim_changes(ts);
CREATE TABLE IF NOT EXISTS fim_meta(k TEXT PRIMARY KEY, v TEXT);
"""


def _norm(p: str) -> str:
    return p.replace("\\", "/").lower()


def _real_hash(h) -> bool:
    """실제 내용 해시인가 ('skipped:size' 같은 표시나 읽기 실패(None)가 아닌가)."""
    return bool(h) and not str(h).startswith("skipped")


def default_paths() -> list[str]:
    return list(DEFAULT_PATHS_WINDOWS if os.name == "nt" else DEFAULT_PATHS_LINUX)


class FIMMonitor:
    """파일 무결성 감시 스레드. cfg 는 전체 설정(dict) 또는 그 안의 fim 섹션."""

    def __init__(self, cfg: dict, conn, lock, engine=None, clock=time.time):
        c = cfg.get("fim") if isinstance(cfg.get("fim"), dict) else cfg
        self.enabled = bool(c.get("enabled", True))
        self.paths = list(c.get("paths") or default_paths())
        self.recursive = bool(c.get("recursive", True))
        self.exclude = [_norm(x) for x in (c.get("exclude") or DEFAULT_EXCLUDE)]
        self.interval = max(10.0, float(c.get("interval", 300)))
        self.max_files = int(c.get("max_files", 20000))
        self.max_size = int(c.get("max_size_mb", 50) * 1024 * 1024)
        self.algo = str(c.get("hash", "sha256")).lower()
        if self.algo not in hashlib.algorithms_guaranteed:
            self.algo = "sha256"
        self.follow = bool(c.get("follow_symlinks", False))
        self.always_hash = bool(c.get("always_hash", False))
        self.critical = [_norm(x) for x in (c.get("critical_patterns") or DEFAULT_CRITICAL)]
        self.webroots = [_norm(x) for x in (c.get("webroot_patterns") or DEFAULT_WEBROOTS)]
        self.webroot_exclude = [_norm(x) for x in (c.get("webroot_exclude") or [])]
        self._explicit: set = set()     # 설정에 직접 적은 파일 경로 (심볼릭 링크여도 대상을 본다)
        self._ctimes: dict = {}         # 경로 -> 지난 검사 때의 ctime (메모리에만 둔다)
        self._trunc_alerted = False
        self.max_alerts = int(c.get("max_alerts_per_scan", 20))
        self.keep_changes = int(c.get("keep_changes", 5000))
        self.conn, self.lock, self.engine, self.clock = conn, lock, engine, clock
        self.host = socket.gethostname()
        self.last_scan: dict = {}
        self._stop = threading.Event()
        self._scan_lock = threading.Lock()
        self._thread = None
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    # ------------------------------------------------------------ 공개 API
    def start(self):
        if not self.enabled or self._thread:
            return
        self._thread = threading.Thread(target=self._loop, name="fim", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def baseline_reset(self):
        """기준선을 지운다. 다음 검사가 새 기준선을 조용히 만든다."""
        with self.lock:
            self.conn.execute("DELETE FROM fim_baseline")
            self.conn.execute("DELETE FROM fim_meta WHERE k='initialized'")
            self.conn.commit()

    def list_changes(self, limit: int = 200, since: float = 0.0) -> list[dict]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT id,ts,kind,path,severity,detail,old,new FROM fim_changes WHERE ts>=? "
                "ORDER BY id DESC LIMIT ?", (since, limit)).fetchall()
        out = []
        for r in rows:
            out.append({"id": r[0], "ts": r[1], "kind": r[2], "path": r[3], "severity": r[4],
                        "detail": r[5], "old": json.loads(r[6]) if r[6] else None,
                        "new": json.loads(r[7]) if r[7] else None})
        return out

    def status(self) -> dict:
        with self.lock:
            n = self.conn.execute("SELECT COUNT(*) FROM fim_baseline").fetchone()[0]
        return {"enabled": self.enabled, "paths": self.paths, "interval": self.interval,
                "baseline_files": n, "initialized": self._initialized(), "last_scan": self.last_scan}

    def scan_once(self) -> list[dict]:
        """한 번 검사하고 변경 목록을 돌려준다. 첫 검사(기준선 생성)는 빈 목록."""
        with self._scan_lock:
            return self._scan()

    # ------------------------------------------------------------ 내부
    def _loop(self):
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as e:  # noqa: BLE001  감시 스레드는 죽으면 안 된다
                log.exception("FIM 검사 오류: %s", e)
            self._stop.wait(self.interval)

    def _initialized(self) -> bool:
        with self.lock:
            return self.conn.execute("SELECT 1 FROM fim_meta WHERE k='initialized'").fetchone() is not None

    def _excluded(self, path: str) -> bool:
        n = _norm(path)
        base = n.rsplit("/", 1)[-1]
        if self._web_script(n):
            # 웹에서 실행될 수 있는 파일은 일반 exclude 로 빼지 않는다. '*/.git/*' 가 기본 제외라
            # /var/www/html/.git/shell.php 같은 웹셸이 감시에서 빠지던 것을 막는다.
            return any(fnmatch.fnmatchcase(n, p) or fnmatch.fnmatchcase(base, p) for p in self.webroot_exclude)
        return any(fnmatch.fnmatchcase(n, p) or fnmatch.fnmatchcase(base, p) for p in self.exclude)

    def _in_webroot(self, n: str) -> bool:
        return any(fnmatch.fnmatchcase(n, w) for w in self.webroots)

    def _web_script(self, n: str) -> bool:
        return self._in_webroot(n) and any(fnmatch.fnmatchcase(n, x) for x in WEBSHELL_EXT)

    def _prune_dir(self, path: str) -> bool:
        """이 폴더 아래를 통째로 건너뛸지. 웹 루트 안의 폴더는 스크립트 파일을 봐야 하므로 건너뛰지 않는다."""
        n = _norm(path)
        base = n.rsplit("/", 1)[-1]
        pats = self.webroot_exclude if self._in_webroot(n) else self.exclude
        return any(fnmatch.fnmatchcase(n, p) or fnmatch.fnmatchcase(base, p) for p in pats)

    def _expand(self) -> list[str]:
        out = []
        for p in self.paths:
            p = os.path.expandvars(os.path.expanduser(str(p)))
            if any(ch in p for ch in "*?["):
                out += sorted(glob.glob(p))
            else:
                out.append(p)
        return out

    def _iter_files(self):
        """(path) 를 낸다. 심볼릭 링크 폴더는 follow_symlinks 가 false 면 따라가지 않는다."""
        for root in self._expand():
            # 설정에 직접 적은 경로는 심볼릭 링크여도 대상을 본다. RHEL 계열의 /etc/rc.local 이나
            # 배포 폴더를 가리키는 /var/www 처럼 링크인 경로가 '링크 대상 이름'만 기록되고
            # 실제 내용 변경은 놓치던 것을 막는다.
            try:
                st = os.stat(root)
            except OSError:
                try:
                    st = os.lstat(root)  # 대상이 없는 링크
                except OSError:
                    continue
            if self._excluded(root):
                continue
            if not stat.S_ISDIR(st.st_mode):
                self._explicit.add(os.path.normpath(root))
                yield os.path.normpath(root)
                continue
            if self.recursive:
                for d, dirs, files in os.walk(root, followlinks=self.follow, onerror=lambda e: None):
                    dirs[:] = sorted(x for x in dirs if not self._prune_dir(os.path.join(d, x)))
                    for f in sorted(files):
                        fp = os.path.join(d, f)
                        if not self._excluded(fp):
                            yield os.path.normpath(fp)
            else:
                try:
                    names = sorted(os.listdir(root))
                except OSError:
                    continue
                for f in names:
                    fp = os.path.join(root, f)
                    if not self._excluded(fp) and os.path.isfile(fp):
                        yield os.path.normpath(fp)

    def _hash(self, path: str, follow: bool = True) -> str | None:
        """일반 파일만 해시한다. 검사와 열기 사이에 파이프·링크로 바꿔치기해도 멈추거나 따라가지 않는다."""
        h = hashlib.new(self.algo)
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0) \
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
        if not follow:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return None
            f = os.fdopen(fd, "rb")
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None
        try:
            with f:
                while True:
                    b = f.read(CHUNK)
                    if not b:
                        break
                    h.update(b)
        except OSError:
            return None
        return h.hexdigest()

    def _entry(self, path: str, old: dict | None, ctimes: dict | None = None) -> dict | None:
        follow = self.follow or path in self._explicit
        try:
            st = os.stat(path) if follow else os.lstat(path)
        except OSError:
            if not follow:
                return None
            try:
                st = os.lstat(path)
            except OSError:
                return None
        e = {"size": st.st_size, "mtime": round(st.st_mtime, 6), "mode": stat.S_IMODE(st.st_mode),
             "uid": getattr(st, "st_uid", 0), "gid": getattr(st, "st_gid", 0), "sha256": None}
        # 리눅스의 ctime 은 내용을 바꾸거나 수정 시각을 되돌려도(touch -r) 바뀐다. 해시 재사용 조건에 넣어
        # '크기 같게 고친 뒤 수정 시각 복원'을 놓치지 않게 한다. (Windows 의 st_ctime 은 만든 시각이라 쓰지 않는다)
        ctime = getattr(st, "st_ctime", None) if os.name != "nt" else None
        same_ctime = os.name == "nt" or (ctime is not None and self._ctimes.get(path) == ctime)
        if ctimes is not None:
            ctimes[path] = ctime
        if stat.S_ISLNK(st.st_mode):
            try:
                e["sha256"] = "link:" + os.readlink(path)
            except OSError:
                e["sha256"] = "link:?"
        elif not stat.S_ISREG(st.st_mode):
            # FIFO 를 열면 쓰는 쪽이 나타날 때까지 멈춘다. 웹 서버 계정이 감시 폴더에 mkfifo 한 번으로
            # 파일 감시 전체를 멈출 수 있었다. 종류만 기록하고 열지 않는다.
            kind = ("fifo" if stat.S_ISFIFO(st.st_mode) else "socket" if stat.S_ISSOCK(st.st_mode)
                    else "device" if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode) else "other")
            e["sha256"] = "special:" + kind
        elif st.st_size > self.max_size:
            e["sha256"] = "skipped:size"
        elif (old and not self.always_hash and same_ctime and old["size"] == e["size"]
              and old["mtime"] == e["mtime"] and _real_hash(old["sha256"])):
            e["sha256"] = old["sha256"]
        else:
            e["sha256"] = self._hash(path, follow)
        return e

    def _severity(self, path: str, kind: str) -> tuple[int, str | None]:
        n = _norm(path)
        if kind == "added" and any(fnmatch.fnmatchcase(n, w) for w in self.webroots) \
                and any(fnmatch.fnmatchcase(n, x) for x in WEBSHELL_EXT):
            return 4, "웹 루트에 새 스크립트 파일 생성 (웹셸 의심)"
        if any(fnmatch.fnmatchcase(n, p) for p in self.critical):
            return 3, None
        return 2, None

    def _scan(self) -> list[dict]:
        t0 = self.clock()
        with self.lock:
            rows = self.conn.execute(
                "SELECT path,sha256,size,mtime,mode,uid,gid FROM fim_baseline").fetchall()
        base = {r[0]: {"sha256": r[1], "size": r[2], "mtime": r[3], "mode": r[4], "uid": r[5], "gid": r[6]}
                for r in rows}
        initialized = self._initialized()
        current: dict = {}
        ctimes: dict = {}
        truncated = False
        for p in self._iter_files():
            if p in current:
                continue
            if len(current) >= self.max_files:
                truncated = True
                log.warning("FIM: 감시 파일 수가 max_files(%d)를 넘어 나머지는 건너뜁니다", self.max_files)
                break
            e = self._entry(p, base.get(p), ctimes)
            if e is not None:
                current[p] = e
        self._ctimes = ctimes

        changes: list[dict] = []
        if initialized:
            for p, e in current.items():
                old = base.get(p)
                if old is None:
                    changes.append(self._change("added", p, None, e))
                    continue
                diff = []
                if _real_hash(e["sha256"]) and _real_hash(old["sha256"]):
                    if e["sha256"] != old["sha256"]:
                        diff.append("content")
                elif e["size"] != old["size"] or e["mtime"] != old["mtime"]:
                    # 해시가 없는 파일(너무 크거나 읽을 수 없음)은 크기와 수정 시각으로 비교한다.
                    # 크기만 보면 같은 크기로 덮어쓴 변경을 놓친다.
                    diff.append("content")
                if e["mode"] != old["mode"]:
                    diff.append("mode")
                if os.name != "nt" and (e["uid"] != old["uid"] or e["gid"] != old["gid"]):
                    diff.append("owner")
                if diff:
                    changes.append(self._change("modified", p, old, e, diff))
            if not truncated:
                for p, old in base.items():
                    if p not in current:
                        changes.append(self._change("deleted", p, old, None))

        now = self.clock()
        with self.lock:
            self.conn.execute("DELETE FROM fim_baseline")
            self.conn.executemany(
                "INSERT INTO fim_baseline(path,sha256,size,mtime,mode,uid,gid,ts) VALUES(?,?,?,?,?,?,?,?)",
                [(p, e["sha256"], e["size"], e["mtime"], e["mode"], e["uid"], e["gid"], now)
                 for p, e in current.items()])
            self.conn.execute("INSERT OR REPLACE INTO fim_meta(k,v) VALUES('initialized',?)", (str(now),))
            for c in changes:
                self.conn.execute(
                    "INSERT INTO fim_changes(ts,kind,path,severity,detail,old,new) VALUES(?,?,?,?,?,?,?)",
                    (now, c["kind"], c["path"], c["severity"], ",".join(c["changed"]),
                     json.dumps(c["old"], ensure_ascii=False) if c["old"] else None,
                     json.dumps(c["new"], ensure_ascii=False) if c["new"] else None))
            if changes:
                self.conn.execute("DELETE FROM fim_changes WHERE id <= (SELECT MAX(id) FROM fim_changes) - ?",
                                  (self.keep_changes,))
            self.conn.commit()
        self.last_scan = {"ts": now, "files": len(current), "changes": len(changes), "truncated": truncated,
                          "baseline_created": not initialized, "seconds": round(now - t0, 3)}
        if changes:
            self._alert(changes)
        if truncated and not self._trunc_alerted:
            self._trunc_alerted = True
            self._alert_truncated(len(current))
        elif not truncated:
            self._trunc_alerted = False
        return changes

    def _alert_truncated(self, n: int):
        """감시 대상이 상한을 넘어 일부를 보지 못한다는 것을 한 번 알린다 (로그에만 남으면 아무도 모른다)."""
        if self.engine is None:
            return
        try:
            self.engine.raise_alert(Alert(
                rule_id="fim.truncated", title="파일 변경 감시 범위 초과 (일부 파일 미감시)", severity=2,
                category="integrity", mitre="", src_ip=None, user=None, host=self.host, source="fim",
                description=(f"감시 대상 파일이 상한(max_files={self.max_files})을 넘어 {n}개까지만 감시하고 "
                             "나머지는 건너뛰었습니다. 건너뛴 파일의 변경은 탐지되지 않습니다. "
                             "config.yaml 의 fim.max_files 를 늘리거나 fim.paths 를 줄이세요."),
                samples=[{"max_files": self.max_files, "watched": n}]))
        except Exception as e:  # noqa: BLE001
            log.warning("FIM 경보 전달 실패: %s", e)

    def _change(self, kind, path, old, new, diff=None) -> dict:
        sev, title = self._severity(path, kind)
        return {"kind": kind, "path": path, "severity": sev, "title": title,
                "changed": diff or ["content"], "old": old, "new": new}

    @staticmethod
    def _sample(c: dict) -> dict:
        o, n = c["old"] or {}, c["new"] or {}
        s = {"path": c["path"], "kind": c["kind"], "changed": c["changed"],
             "old_hash": o.get("sha256"), "new_hash": n.get("sha256"),
             "old_size": o.get("size"), "new_size": n.get("size"),
             "old_mtime": o.get("mtime"), "new_mtime": n.get("mtime")}
        if "mode" in c["changed"] or "owner" in c["changed"]:
            s.update({"old_mode": oct(o.get("mode") or 0), "new_mode": oct(n.get("mode") or 0),
                      "old_owner": f"{o.get('uid')}:{o.get('gid')}", "new_owner": f"{n.get('uid')}:{n.get('gid')}"})
        return s

    def _alert(self, changes: list[dict]):
        if self.engine is None:
            return
        alerts = []
        if len(changes) > self.max_alerts:
            sev = max(c["severity"] for c in changes)
            cnt = {k: sum(1 for c in changes if c["kind"] == k) for k in KIND_KO}
            top = sorted(changes, key=lambda c: -c["severity"])
            alerts.append(Alert(
                rule_id="fim.bulk", title=f"파일 대량 변경 감지 ({len(changes)}건)", severity=sev,
                category="integrity", mitre="T1565.001", src_ip=None, user=None, host=self.host, source="fim",
                description=(f"한 번의 검사에서 파일 {len(changes)}건이 바뀌었습니다 (추가 {cnt['added']}, 변경 "
                             f"{cnt['modified']}, 삭제 {cnt['deleted']}). 업데이트/배포 작업이 아니라면 랜섬웨어나 "
                             f"침입을 의심하고 즉시 확인하세요. 중요 파일: "
                             + ", ".join(c["path"] for c in top[:5] if c["severity"] >= 3)),
                samples=[self._sample(c) for c in top[:20]], count=len(changes)))
        else:
            for c in changes:
                k = c["kind"]
                if c["title"]:
                    title = c["title"]
                elif k == "modified" and "content" not in c["changed"]:
                    title = "파일 권한/소유자 변경"
                else:
                    title = f"감시 파일 {KIND_KO[k]}"
                if c["severity"] >= 3 and not c["title"]:
                    title = "중요 " + title
                desc = f"{c['path']} 파일이 {KIND_KO[k]}되었습니다."
                if k == "modified":
                    parts = {"content": "내용", "mode": "권한", "owner": "소유자"}
                    desc += " 바뀐 항목: " + ", ".join(parts[x] for x in c["changed"]) + "."
                desc += " 본인이나 관리자가 한 작업이 아니라면 침입 흔적일 수 있으니 확인하세요."
                alerts.append(Alert(
                    rule_id=f"fim.{k}", title=title, severity=c["severity"], category="integrity",
                    mitre="T1565.001" if k != "added" else "T1105", src_ip=None, user=None, host=self.host,
                    source="fim", description=desc, samples=[self._sample(c)]))
        for a in alerts:
            try:
                self.engine.raise_alert(a)
            except Exception as e:  # noqa: BLE001
                log.warning("FIM 경보 전달 실패: %s", e)
