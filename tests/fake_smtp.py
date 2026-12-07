"""테스트용 최소 SMTP 서버. 받은 메일을 메모리(또는 폴더)에 저장만 하고 외부로 보내지 않는다.

  python tests/fake_smtp.py 2525 data/mailbox   # 단독 실행: 받은 메일을 .eml 로 저장
"""
from __future__ import annotations

import os
import socketserver
import sys
import threading
import time


class _Handler(socketserver.StreamRequestHandler):
    def w(self, line: str):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self.w("220 fake-smtp ready")
        mail_from, rcpts = None, []
        while True:
            raw = self.rfile.readline()
            if not raw:
                return
            cmd = raw.decode(errors="replace").strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                self.w("250 fake-smtp")
            elif up.startswith("MAIL FROM"):
                mail_from, rcpts = cmd[10:].strip(), []
                self.w("250 OK")
            elif up.startswith("RCPT TO"):
                rcpts.append(cmd[8:].strip())
                self.w("250 OK")
            elif up == "DATA":
                self.w("354 end with .")
                lines = []
                while True:
                    ln = self.rfile.readline()
                    if ln in (b".\r\n", b".\n", b""):
                        break
                    lines.append(ln[1:] if ln.startswith(b"..") else ln)
                self.server.store(mail_from, rcpts, b"".join(lines))
                self.w("250 queued")
            elif up == "QUIT":
                self.w("221 bye")
                return
            else:
                self.w("250 OK")


class FakeSMTP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int = 0, folder: str | None = None):
        super().__init__(("127.0.0.1", port), _Handler)
        self.messages: list = []
        self.folder = folder

    def store(self, mail_from, rcpts, data: bytes):
        self.messages.append((mail_from, rcpts, data))
        if self.folder:
            os.makedirs(self.folder, exist_ok=True)
            with open(os.path.join(self.folder, f"{time.time():.3f}.eml"), "wb") as f:
                f.write(data)

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self


if __name__ == "__main__":
    srv = FakeSMTP(int(sys.argv[1]) if len(sys.argv) > 1 else 2525, sys.argv[2] if len(sys.argv) > 2 else None)
    print(f"fake smtp on 127.0.0.1:{srv.server_address[1]}", flush=True)
    srv.serve_forever()
