"""관제 데이터 자동 백업과 복원.

- 매일 정해진 시각(기본 03:00)에 경보 DB, 원본 로그 DB, 설정 파일을 zip 하나로 묶는다.
- DB 는 SQLite 온라인 백업으로 복사한 뒤 무결성 검사(integrity_check)를 통과해야 저장한다.
- 같은 디스크만 쓰면 랜섬웨어가 백업까지 암호화하므로, copy_to 에 USB/NAS 경로를 적어 두면 거기에도 복사한다.
- 최근 keep 개만 남긴다. 실패하면 '높음' 경보를 올린다(메일로 알림).
- 복원: 서버를 멈춘 뒤 python run.py --restore <zip>  (현재 파일은 *.before-restore 로 남겨 둔다)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import zipfile
from datetime import datetime

from .models import Alert

log = logging.getLogger("sels.backup")
PREFIX = "sels-backup-"


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _sqlite_copy(src: str, dst: str):
    """실행 중인 DB 를 일관된 상태로 복사 (별도 읽기 연결 → 쓰는 쪽을 막지 않음)."""
    s = sqlite3.connect(src, timeout=30)
    d = sqlite3.connect(dst)
    try:
        s.backup(d, pages=2048, sleep=0.005)
        ok = d.execute("PRAGMA integrity_check").fetchone()[0]
        if ok != "ok":
            raise RuntimeError(f"백업본 무결성 검사 실패: {ok}")
    finally:
        d.close()
        s.close()


class BackupManager:
    def __init__(self, cfg: dict, base_dir: str, engine=None, storage=None, config_path: str | None = None,
                 event_db: str | None = None):
        c = cfg.get("backup") or {}
        self.enabled = bool(c.get("enabled", True))
        d = c.get("dir")  # 비우면 데이터베이스와 같은 폴더의 backups
        self.dir = (d if os.path.isabs(d) else os.path.join(base_dir, d)) if d else             os.path.join(os.path.dirname(os.path.abspath(cfg["database"])), "backups")
        self.copy_to = [p for p in (c.get("copy_to") or []) if p]
        self.keep = max(1, int(c.get("keep", 14)))
        self.time = str(c.get("time", "03:00") or "")
        self.include_events = bool(c.get("include_events", True))
        self.main_db = cfg["database"]
        self.event_db = event_db
        self.config_path = config_path
        self.engine, self.storage = engine, storage
        self.lock = threading.Lock()
        self.state = {"last_ok": None, "last_file": "", "last_error": "", "last_try": None, "running": False}
        if storage is not None:
            try:
                self.state.update(json.loads(storage.get_kv("backup_state") or "{}"))
                self.state["running"] = False
            except ValueError:
                pass

    # ---------------------------------------------------------------- 실행
    def run(self, reason: str = "manual") -> dict:
        if not self.lock.acquire(blocking=False):
            return {"ok": False, "message": "이미 백업 중입니다"}
        self.state.update(running=True, last_try=time.time())
        try:
            path = self._make()
            copied, copy_errors = [], []
            for target in self.copy_to:
                try:
                    os.makedirs(target, exist_ok=True)
                    shutil.copy2(path, os.path.join(target, os.path.basename(path)))
                    self._prune(target)
                    copied.append(target)
                except OSError as e:
                    copy_errors.append(f"{target}: {e}")
            self._prune(self.dir)
            self.state.update(last_ok=time.time(), last_file=path, last_error="; ".join(copy_errors)[:500],
                              size=os.path.getsize(path), copied_to=copied)
            log.info("백업 완료 (%s): %s", reason, path)
            if copy_errors:
                self._alert("백업 사본을 다른 위치에 복사하지 못함", "백업 파일은 만들었지만 copy_to 경로에 복사하지 못했습니다: "
                            + "; ".join(copy_errors), 2)
            return {"ok": True, "message": f"백업 완료: {os.path.basename(path)}", "file": path, "copied_to": copied,
                    "copy_errors": copy_errors}
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e}"[:500]
            self.state.update(last_error=err)
            log.error("백업 실패: %s", err)
            self._alert("관제 데이터 백업 실패", f"자동 백업이 실패했습니다: {err}. 디스크 공간과 백업 폴더 권한을 확인하세요.", 3)
            return {"ok": False, "message": "백업 실패: " + err}
        finally:
            self.state["running"] = False
            self._save_state()
            self.lock.release()

    def _make(self) -> str:
        os.makedirs(self.dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        final = os.path.join(self.dir, f"{PREFIX}{stamp}.zip")
        with tempfile.TemporaryDirectory(dir=self.dir) as tmp:
            files = {"sels.db": self.main_db}
            if self.include_events and self.event_db and os.path.exists(self.event_db):
                files["events.db"] = self.event_db
            manifest = {"created": time.time(), "host": socket.gethostname(), "files": {}}
            staged = []
            for name, src in files.items():
                dst = os.path.join(tmp, name)
                _sqlite_copy(src, dst)
                manifest["files"][name] = {"sha256": _sha256(dst), "size": os.path.getsize(dst)}
                staged.append((name, dst))
            if self.config_path and os.path.exists(self.config_path):
                staged.append(("config.yaml", self.config_path))
                manifest["files"]["config.yaml"] = {"sha256": _sha256(self.config_path),
                                                   "size": os.path.getsize(self.config_path)}
            settings = os.path.join(os.path.dirname(self.main_db), "settings.json")
            if os.path.exists(settings):
                staged.append(("settings.json", settings))
                manifest["files"]["settings.json"] = {"sha256": _sha256(settings), "size": os.path.getsize(settings)}
            part = final + ".partial"
            with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
                for name, p in staged:
                    z.write(p, name)
                z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1))
            with zipfile.ZipFile(part) as z:  # 만든 파일을 다시 열어 확인
                bad = z.testzip()
                if bad:
                    raise RuntimeError(f"백업 파일 손상: {bad}")
            try:
                os.chmod(part, 0o600)  # 계정 해시·에이전트 비밀키·설정이 들어 있다
            except OSError:
                pass
            os.replace(part, final)
        return final

    def _prune(self, folder: str):
        files = sorted(f for f in os.listdir(folder) if f.startswith(PREFIX) and f.endswith(".zip"))
        for f in files[:-self.keep]:
            try:
                os.remove(os.path.join(folder, f))
            except OSError:
                pass

    def _alert(self, title: str, desc: str, sev: int):
        if self.engine is None:
            return
        self.engine.raise_alert(Alert(rule_id="soc.backup", title=title, severity=sev, category="monitoring",
                                      mitre="", src_ip=None, user=None, host=socket.gethostname(), source="soc",
                                      description=desc))

    def _save_state(self):
        if self.storage is not None:
            self.storage.set_kv("backup_state", json.dumps(self.state, ensure_ascii=False))

    # ---------------------------------------------------------------- 조회
    def list(self) -> list[dict]:
        if not os.path.isdir(self.dir):
            return []
        out = []
        for f in sorted(os.listdir(self.dir), reverse=True):
            if f.startswith(PREFIX) and f.endswith(".zip"):
                p = os.path.join(self.dir, f)
                out.append({"name": f, "size": os.path.getsize(p), "mtime": os.path.getmtime(p)})
        return out

    def status(self) -> dict:
        return {"enabled": self.enabled, "dir": self.dir, "copy_to": self.copy_to, "keep": self.keep,
                "time": self.time, **self.state, "files": self.list()[:self.keep]}

    # ---------------------------------------------------------------- 예약
    def due(self, now: datetime | None = None) -> bool:
        if not self.enabled or not self.time:
            return False
        try:
            hh, mm = (int(x) for x in self.time.split(":"))
        except ValueError:
            return False
        now = now or datetime.now()
        last = self.state.get("last_ok")
        if (now.hour, now.minute) < (hh, mm):
            return False
        return not last or datetime.fromtimestamp(last).date() < now.date()

    def start(self):
        if self.enabled:
            threading.Thread(target=self._loop, name="backup", daemon=True).start()

    def _loop(self):
        while True:
            time.sleep(60)
            try:
                if self.due() and (not self.state.get("last_try") or time.time() - self.state["last_try"] > 3600):
                    self.run("scheduled")
            except Exception as e:  # noqa: BLE001
                log.exception("백업 예약 오류: %s", e)


RESTORE_NAMES = ("sels.db", "events.db", "config.yaml", "settings.json")
RESTORE_MAX_BYTES = 64 * 1024 ** 3


def restore(zip_path: str, main_db: str, event_db: str | None = None, config_path: str | None = None) -> list[str]:
    """서버를 멈춘 상태에서 호출. 해시를 확인한 뒤 파일을 되돌린다. 바뀐 파일 목록을 돌려준다."""
    with zipfile.ZipFile(zip_path) as z:
        manifest = json.loads(z.read("manifest.json"))
        with tempfile.TemporaryDirectory() as tmp:
            for name, meta in manifest["files"].items():
                if name not in RESTORE_NAMES:
                    raise ValueError(f"잘못된 파일 이름: {name}")
                if not isinstance(meta, dict) or z.getinfo(name).file_size > RESTORE_MAX_BYTES:
                    raise ValueError(f"{name} 이 너무 크거나 목록 형식이 잘못되었습니다")
                z.extract(name, tmp)
                if _sha256(os.path.join(tmp, name)) != meta["sha256"]:
                    raise ValueError(f"{name} 해시가 맞지 않습니다 (백업 파일 손상)")
            targets = {"sels.db": main_db,
                       "settings.json": os.path.join(os.path.dirname(main_db), "settings.json")}
            if event_db:
                targets["events.db"] = event_db
            if config_path:
                targets["config.yaml"] = config_path
            done = []
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            for name, dst in targets.items():
                src = os.path.join(tmp, name)
                if not os.path.exists(src):
                    continue
                if os.path.exists(dst):
                    os.replace(dst, f"{dst}.before-restore-{stamp}")
                for ext in ("-wal", "-shm"):
                    if os.path.exists(dst + ext):
                        os.remove(dst + ext)
                shutil.copy2(src, dst)
                done.append(dst)
            return done
