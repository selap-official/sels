"""알림 채널 테스트: 네트워크 없이 urlopen 을 가짜로 바꿔 요청 내용을 검증한다."""
import io
import json
import logging
import os
import sys
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sels import channels as ch  # noqa: E402
from sels.channels import (DiscordChannel, SlackChannel, TelegramChannel, WebhookChannel,  # noqa: E402
                               build_channels, chunk_text, send_all, verify_signature)

TOKEN = "123456789:AAAbbbCCCdddEEEfffGGGhhhIIIjjjKKKlll"
SLACK = "https://hooks.slack.com/services/T000/B000/SuperSecretPart123"


class Resp:
    def __init__(self, status=200, body=b'{"ok":true}'):
        self.status, self.body = status, body

    def read(self, n=-1):
        return self.body

    def getcode(self):
        return self.status

    def close(self):
        pass


class FakeOpen:
    def __init__(self, responses=None, exc=None):
        self.reqs, self.timeouts = [], []
        self.responses = list(responses or [])
        self.exc = exc

    def __call__(self, req, timeout):
        self.reqs.append(req)
        self.timeouts.append(timeout)
        if self.exc:
            raise self.exc
        return self.responses.pop(0) if self.responses else Resp()

    def bodies(self):
        return [json.loads(r.data.decode("utf-8")) for r in self.reqs]


class TestTelegram(unittest.TestCase):
    def test_send_plain_and_chunked(self):
        fo = FakeOpen()
        t = TelegramChannel(TOKEN, "-100123", urlopen=fo)
        text = "\n".join(f"줄 {i} <b>x</b> *y* " + "가" * 50 for i in range(200))  # 1만 자 이상
        ok, msg = t.send("[SelS][심각] 제목", text, "<p>html</p>")
        self.assertTrue(ok, msg)
        bodies = fo.bodies()
        self.assertGreater(len(bodies), 2)
        for b in bodies:
            self.assertLessEqual(len(b["text"]), 4096)
            self.assertNotIn("parse_mode", b)
            self.assertEqual(b["chat_id"], "-100123")
        self.assertEqual("".join(b["text"] for b in bodies).replace("\n", ""),
                         ("[SelS][심각] 제목\n\n" + text).replace("\n", ""))
        self.assertEqual(fo.reqs[0].full_url, f"https://api.telegram.org/bot{TOKEN}/sendMessage")
        self.assertEqual(fo.reqs[0].get_method(), "POST")
        self.assertTrue(all(t > 0 for t in fo.timeouts))
        self.assertNotIn(TOKEN, msg)

    def test_api_error_and_bad_config(self):
        fo = FakeOpen([Resp(200, b'{"ok":false,"description":"chat not found"}')])
        ok, msg = TelegramChannel(TOKEN, 1, urlopen=fo).send("s", "t")
        self.assertFalse(ok)
        self.assertIn("chat not found", msg)
        for bad in ("", "abc", "123:short", "123:AAAbbbCCCdddEEEfffGGG/../x"):
            with self.assertRaises(ValueError):
                TelegramChannel(bad, 1)
        with self.assertRaises(ValueError):
            TelegramChannel(TOKEN, "1; drop")
        with self.assertRaises(ValueError):
            TelegramChannel(TOKEN, 1, api_base="http://api.telegram.org")

    def test_chunk_text(self):
        self.assertEqual(chunk_text("", 10), [""])
        self.assertEqual(chunk_text("a" * 25, 10), ["a" * 10, "a" * 10, "a" * 5])
        self.assertEqual(chunk_text("aaaaaa\nbbbbbb", 10), ["aaaaaa", "bbbbbb"])


class TestSlack(unittest.TestCase):
    def test_escape(self):
        fo = FakeOpen([Resp(200, b"ok")])
        s = SlackChannel(SLACK, urlopen=fo)
        ok, _ = s.send("<!channel> 경보 & 공지", "공격 <http://evil|클릭> <@U123> a&b")
        self.assertTrue(ok)
        text = fo.bodies()[0]["text"]
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)
        self.assertIn("&lt;!channel&gt; 경보 &amp; 공지", text)
        self.assertIn("&lt;http://evil|클릭&gt;", text)
        self.assertIn("a&amp;b", text)
        self.assertEqual(fo.reqs[0].get_header("Content-type"), "application/json; charset=utf-8")

    def test_http_status_error(self):
        err = urllib.error.HTTPError(SLACK, 404, "Not Found", {}, io.BytesIO(b"no_service"))
        ok, msg = SlackChannel(SLACK, urlopen=FakeOpen(exc=err)).send("s", "t")
        self.assertFalse(ok)
        self.assertIn("404", msg)
        self.assertNotIn("SuperSecretPart123", msg)
        ok, msg = SlackChannel(SLACK, urlopen=FakeOpen([Resp(500, b"x")])).send("s", "t")
        self.assertFalse(ok)

    def test_https_required(self):
        with self.assertRaises(ValueError):
            SlackChannel("http://hooks.slack.com/services/x")
        with self.assertRaises(ValueError):
            SlackChannel("file:///etc/passwd")
        with self.assertRaises(ValueError):
            SlackChannel("https://user:pw@hooks.slack.com/x")


class TestWebhook(unittest.TestCase):
    def test_signature(self):
        fo = FakeOpen()
        w = WebhookChannel("https://soar.example.co.kr/hook", secret="s3cr3t-key", urlopen=fo)
        ok, _ = w.send("[SelS][높음] SSH 무차별 대입", "본문", "<b>x</b>", {"alert_ids": [1, 2]})
        self.assertTrue(ok)
        req = fo.reqs[0]
        body = req.data
        d = json.loads(body)
        self.assertEqual((d["subject"], d["text"], d["severity"], d["severity_name"], d["alert_ids"]),
                         ("[SelS][높음] SSH 무차별 대입", "본문", 3, "높음", [1, 2]))
        self.assertNotIn("html", d)
        ts, sig = req.get_header("X-sels-timestamp"), req.get_header("X-sels-signature")
        self.assertTrue(sig.startswith("sha256="))
        self.assertTrue(verify_signature("s3cr3t-key", body, ts, sig))
        self.assertFalse(verify_signature("wrong", body, ts, sig))
        self.assertFalse(verify_signature("s3cr3t-key", body + b" ", ts, sig))
        self.assertFalse(verify_signature("s3cr3t-key", body, str(int(time.time()) - 3600), sig))
        self.assertNotIn("s3cr3t-key", body.decode())

    def test_no_secret_no_signature_and_http_policy(self):
        fo = FakeOpen()
        WebhookChannel("https://x.example/h", urlopen=fo).send("s", "t", meta={"severity": "critical"})
        self.assertIsNone(fo.reqs[0].get_header("X-sels-signature"))
        self.assertEqual(fo.bodies()[0]["severity"], 4)
        with self.assertRaises(ValueError):
            WebhookChannel("http://10.0.0.5/h")
        self.assertTrue(WebhookChannel("http://10.0.0.5/h", allow_http=True, urlopen=FakeOpen()).send("s", "t")[0])

    def test_header_injection_dropped(self):
        w = WebhookChannel("https://x.example/h", headers={"X-Api-Key": "abcdefgh123", "Bad\nH": "v",
                                                          "X-Ok": "a\r\nInjected: 1"})
        self.assertEqual(w.headers, {"X-Api-Key": "abcdefgh123"})

    def test_redirect_refused(self):
        err = urllib.error.HTTPError("https://x.example/h", 302, "Found", {"Location": "http://evil"}, None)
        ok, msg = WebhookChannel("https://x.example/h", urlopen=FakeOpen(exc=err)).send("s", "t")
        self.assertFalse(ok)
        self.assertIn("리다이렉트", msg)

    def test_default_opener_refuses_redirect(self):
        h = ch._NoRedirect()
        self.assertIsNone(h.redirect_request(None, None, 302, "Found", {}, "http://evil/"))


class TestDiscord(unittest.TestCase):
    def test_chunk_and_mentions(self):
        fo = FakeOpen([Resp(204, b"")] * 10)
        d = DiscordChannel("https://discord.com/api/webhooks/1/tok", urlopen=fo)
        with mock.patch.object(ch.time, "sleep"):
            ok, _ = d.send("@everyone 경보", "x" * 4500)
        self.assertTrue(ok)
        bodies = fo.bodies()
        self.assertEqual(len(bodies), 3)
        self.assertTrue(all(len(b["content"]) <= 2000 for b in bodies))
        self.assertEqual(bodies[0]["allowed_mentions"], {"parse": []})


class TestFactoryAndSecrets(unittest.TestCase):
    def test_build_channels_env_and_skip_invalid(self):
        cfg = {"notify": {"channels": [
            {"type": "telegram", "chat_id": "42"},
            {"type": "slack", "webhook_url": SLACK, "min_severity": "critical"},
            {"type": "webhook", "url": "http://plain.example/h"},  # https 아님 → 건너뜀
            {"type": "discord", "enabled": False, "webhook_url": "https://discord.com/api/webhooks/1/x"},
            {"type": "carrier-pigeon"},
        ]}}
        with mock.patch.dict(os.environ, {"SELS_TELEGRAM_TOKEN": TOKEN}):
            with self.assertLogs("sels.channels", level="INFO") as cm:
                chs = build_channels(cfg)
        self.assertEqual([c.kind for c in chs], ["telegram", "slack"])
        logs = "\n".join(cm.output)
        self.assertNotIn(TOKEN, logs)
        self.assertNotIn("SuperSecretPart123", logs)
        self.assertNotIn(TOKEN, repr(chs[0]))

    def test_fanout_and_severity_filter(self):
        fo1, fo2 = FakeOpen(), FakeOpen([Resp(200, b"ok")])
        t = TelegramChannel(TOKEN, 1, urlopen=fo1)
        s = SlackChannel(SLACK, urlopen=fo2, min_severity="critical")
        res = send_all([t, s], "[SelS][높음] x", "body")
        self.assertEqual([r[0] for r in res], ["telegram"])
        res = send_all([t, s], "[SelS][심각] x", "body")
        self.assertEqual([(r[0], r[1]) for r in res], [("telegram", True), ("slack", True)])

    def test_secrets_not_in_logs_on_failure(self):
        err = urllib.error.URLError(f"https://api.telegram.org/bot{TOKEN}/sendMessage unreachable")
        t = TelegramChannel(TOKEN, 1, urlopen=FakeOpen(exc=err))
        with self.assertLogs("sels.channels", level=logging.WARNING) as cm:
            ok, msg = t.send("s", "t")
        self.assertFalse(ok)
        self.assertNotIn(TOKEN, msg)
        self.assertNotIn(TOKEN, "\n".join(cm.output))
        self.assertNotIn(TOKEN, t.state["last_error"])
        w = WebhookChannel("https://x.example/h", secret="topsecretvalue",
                           urlopen=FakeOpen(exc=RuntimeError("boom topsecretvalue")))
        with self.assertLogs("sels.channels", level=logging.WARNING) as cm:
            ok, msg = w.send("s", "t")
        self.assertNotIn("topsecretvalue", msg + "\n".join(cm.output))


if __name__ == "__main__":
    unittest.main()
