"""계정/세션/TOTP/감사 로그 테스트. python -m unittest tests/test_auth.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from sels import auth  # noqa: E402
from sels.auth import (AuthStore, check_password_policy, hash_password, hotp, make_router,  # noqa: E402
                           page_guard, require, totp, verify_password)

PW = "Correct-Horse-9"


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make(clock=None, cfg=None):
    store = AuthStore(cfg=cfg or {}, iterations=1000, clock=clock or Clock())
    app = FastAPI()
    app.state.auth_store = store
    app.middleware("http")(page_guard(store))
    app.include_router(make_router(store, cfg or {}))

    @app.get("/")
    def index():
        return {"page": "index"}

    @app.get("/api/data", dependencies=[Depends(require("viewer"))])
    def data():
        return {"ok": 1}

    @app.post("/api/act", dependencies=[Depends(require("analyst"))])
    def act():
        return {"ok": 1}

    return store, TestClient(app, base_url="http://testserver")


def login(c, user="admin", pw=PW, totp_code=None):
    body = {"username": user, "password": pw}
    if totp_code:
        body["totp"] = totp_code
    return c.post("/api/auth/login", json=body)


def csrf(c):
    return {"X-CSRF-Token": c.get("/api/auth/me").json()["csrf"]}


class TestPrimitives(unittest.TestCase):
    def test_hash_verify(self):
        h = hash_password("hello-World1")
        parts = h.split("$")
        self.assertEqual(parts[0], "pbkdf2_sha256")
        self.assertEqual(parts[1], "600000")
        self.assertTrue(verify_password("hello-World1", h))
        self.assertFalse(verify_password("hello-World2", h))
        self.assertFalse(verify_password("x", "garbage"))
        self.assertNotEqual(h, hash_password("hello-World1"))  # salt

    def test_policy(self):
        self.assertIsNotNone(check_password_policy("short1A"))
        self.assertIsNotNone(check_password_policy("abcdefghijkl"))  # 한 종류
        self.assertIsNotNone(check_password_policy("1234567890"))
        self.assertIsNotNone(check_password_policy("Password123"))  # 흔한 비밀번호
        self.assertIsNotNone(check_password_policy("operator2026", "OPERATOR2026"))
        self.assertIsNone(check_password_policy("blue-Tiger-77", "admin"))
        self.assertIsNone(check_password_policy("보안관제비밀번호12"))

    def test_rfc6238(self):
        key = b"12345678901234567890"
        self.assertEqual(hotp(key, 59 // 30, 8), "94287082")
        self.assertEqual(hotp(key, 1111111109 // 30, 8), "07081804")
        import base64
        b32 = base64.b32encode(key).decode()
        self.assertEqual(totp(b32, 59), "287082")
        self.assertEqual(totp(b32, 1111111109), "081804")


class TestTotp(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = AuthStore(iterations=1000, clock=self.clock)
        self.uid = self.store.create_user("alice", PW, "analyst", must_change_pw=False)

    def enable(self):
        secret = self.store.totp_setup(self.uid)["secret"]
        codes = self.store.totp_enable(self.uid, totp(secret, self.clock()))
        return secret, codes

    def test_enroll_requires_code(self):
        self.store.totp_setup(self.uid)
        with self.assertRaises(ValueError):
            self.store.totp_enable(self.uid, "000000" if True else "")
        self.assertFalse(self.store.get_user(self.uid)["totp_enabled"])

    def test_replay_and_window(self):
        secret, _ = self.enable()
        self.clock.t += 30
        code = totp(secret, self.clock())
        self.assertEqual(self.store.verify_second_factor(self.uid, code), "totp")
        self.assertIsNone(self.store.verify_second_factor(self.uid, code))  # 재사용
        self.clock.t += 60
        prev = totp(secret, self.clock() - 30)  # ±1 스텝 허용
        self.assertEqual(self.store.verify_second_factor(self.uid, prev), "totp")
        self.clock.t += 300
        old = totp(secret, self.clock() - 90)
        self.assertIsNone(self.store.verify_second_factor(self.uid, old))

    def test_recovery_single_use(self):
        _, codes = self.enable()
        self.assertEqual(len(codes), 10)
        self.assertEqual(len(set(codes)), 10)
        self.assertEqual(self.store.verify_second_factor(self.uid, codes[0].upper()), "recovery")
        self.assertIsNone(self.store.verify_second_factor(self.uid, codes[0]))
        self.assertEqual(self.store.recovery_remaining(self.uid), 9)
        rows = self.store._q("SELECT code_hash FROM recovery_codes")
        self.assertTrue(all(codes[1] not in r["code_hash"] for r in rows))

    def test_uri(self):
        r = self.store.totp_setup(self.uid)
        self.assertTrue(r["uri"].startswith("otpauth://totp/SelS%20SOC:alice?secret=" + r["secret"]))
        self.assertIn("issuer=SelS%20SOC", r["uri"])


class TestWeb(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store, self.c = make(self.clock)
        self.store.create_user("admin", PW, "admin", must_change_pw=False)

    def test_bootstrap_and_forced_change(self):
        store, c = make()
        self.assertTrue(store.ensure_admin("generated-pw-xyz"))
        self.assertFalse(store.ensure_admin("other"))
        r = login(c, pw="generated-pw-xyz")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["must_change_pw"])
        h = {"X-CSRF-Token": r.json()["csrf"]}
        self.assertEqual(c.get("/api/data").status_code, 403)  # 변경 전 차단
        self.assertEqual(c.get("/", follow_redirects=False).headers["location"], "/login")
        r = c.post("/api/auth/password", json={"current": "generated-pw-xyz", "new": "password123"}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = c.post("/api/auth/password", json={"current": "generated-pw-xyz", "new": "New-Strong-42"}, headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(c.get("/api/data").status_code, 200)
        self.assertFalse(c.get("/api/auth/me").json()["must_change_pw"])

    def test_login_cookie_flags(self):
        r = login(self.c)
        self.assertEqual(r.status_code, 200)
        sc = r.headers["set-cookie"]
        self.assertIn("sels_session=", sc)
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=strict", sc.replace("Strict", "strict"))
        self.assertIn("Path=/", sc)
        self.assertNotIn("Secure", sc)
        token = r.cookies.get("sels_session")
        rows = self.store._q("SELECT token_hash FROM sessions")
        self.assertEqual(len(rows), 1)
        self.assertNotEqual(rows[0]["token_hash"], token)  # 해시만 저장
        me = self.c.get("/api/auth/me").json()
        self.assertEqual((me["username"], me["role"]), ("admin", "admin"))
        self.assertTrue(me["csrf"])

    def test_secure_cookie(self):
        _, c = make(cfg={"auth": {"secure_cookie": True}})
        _.create_user("admin", PW, "admin", must_change_pw=False)
        self.assertIn("Secure", login(c).headers["set-cookie"])
        store2, c2 = make()
        store2.create_user("admin", PW, "admin", must_change_pw=False)
        c2.base_url = "https://testserver"
        self.assertIn("Secure", c2.post("https://testserver/api/auth/login",
                                        json={"username": "admin", "password": PW}).headers["set-cookie"])

    def test_bad_login_generic(self):
        r1 = login(self.c, pw="wrong-password-1")
        r2 = login(self.c, user="nobody", pw="wrong-password-1")
        self.assertEqual(r1.status_code, 401)
        self.assertEqual(r1.json()["detail"], r2.json()["detail"])
        self.assertNotIn("set-cookie", r1.headers)

    def test_unauthenticated(self):
        r = self.c.get("/", follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertEqual(r.headers["location"], "/login")
        r = self.c.get("/api/data")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.headers["content-type"], "application/json")
        self.assertEqual(self.c.get("/login").status_code, 200)
        self.assertEqual(self.c.get("/static/login.js").status_code, 200)
        self.assertEqual(self.c.get("/static/account.js").status_code, 401)
        self.assertEqual(self.c.get("/account", follow_redirects=False).status_code, 303)

    def test_csrf_required(self):
        login(self.c)
        self.assertEqual(self.c.post("/api/act").status_code, 403)
        self.assertEqual(self.c.post("/api/act", headers={"X-CSRF-Token": "nope"}).status_code, 403)
        h = csrf(self.c)
        self.assertEqual(self.c.post("/api/act", headers=h).status_code, 200)
        bad_origin = {**h, "Origin": "http://evil.example"}
        self.assertEqual(self.c.post("/api/act", headers=bad_origin).status_code, 403)
        self.assertEqual(self.c.post("/api/auth/logout").status_code, 403)

    def test_logout(self):
        login(self.c)
        h = csrf(self.c)
        self.assertEqual(self.c.post("/api/auth/logout", headers=h).status_code, 200)
        self.assertEqual(self.store._q("SELECT COUNT(*) n FROM sessions")[0]["n"], 0)
        self.assertEqual(self.c.get("/api/data").status_code, 401)

    def test_idle_and_absolute_expiry(self):
        login(self.c)
        self.clock.t += 29 * 60
        self.assertEqual(self.c.get("/api/data").status_code, 200)  # 갱신
        self.clock.t += 29 * 60
        self.assertEqual(self.c.get("/api/data").status_code, 200)
        self.clock.t += 31 * 60
        self.assertEqual(self.c.get("/api/data").status_code, 401)
        # 절대 만료 12시간
        login(self.c)
        for _ in range(12 * 3):
            self.clock.t += 20 * 60
            if self.c.get("/api/data").status_code != 200:
                break
        self.assertEqual(self.c.get("/api/data").status_code, 401)
        self.assertLessEqual(self.clock.t - 1_800_000_000.0 - 89 * 60, 12 * 3600 + 20 * 60)

    def test_lockout(self):
        for _ in range(5):
            self.assertEqual(login(self.c, pw="wrong-password-1").status_code, 401)
        r = login(self.c)  # 올바른 비밀번호도 잠김
        self.assertEqual(r.status_code, 429)
        self.clock.t += 16 * 60
        self.assertEqual(login(self.c).status_code, 200)

    def test_lockout_per_ip(self):
        for i in range(10):
            login(self.c, user=f"ghost{i}", pw="wrong-password-1")
        self.assertEqual(login(self.c).status_code, 429)

    def test_login_with_totp(self):
        login(self.c)
        h = csrf(self.c)
        # 설정 시작에는 현재 비밀번호가 필요하다 (세션만으로는 2단계 인증을 등록할 수 없다)
        self.assertEqual(self.c.post("/api/auth/totp/setup", headers=h).status_code, 422)
        self.assertEqual(self.c.post("/api/auth/totp/setup", json={"password": "bad-Password1"}, headers=h).status_code, 400)
        secret = self.c.post("/api/auth/totp/setup", json={"password": PW}, headers=h).json()["secret"]
        self.assertEqual(self.c.post("/api/auth/totp/enable", json={"code": "123456"}, headers=h).status_code, 400)
        r = self.c.post("/api/auth/totp/enable", json={"code": totp(secret, self.clock())}, headers=h)
        self.assertEqual(r.status_code, 200)
        codes = r.json()["recovery_codes"]
        self.c.post("/api/auth/logout", headers=h)

        r = login(self.c)
        self.assertEqual(r.status_code, 401)
        self.assertTrue(r.json()["need_totp"])
        self.assertNotIn("set-cookie", r.headers)
        r = login(self.c, totp_code="000000")
        self.assertEqual(r.status_code, 401)
        self.assertTrue(r.json()["need_totp"])
        self.clock.t += 30
        code = totp(secret, self.clock())
        self.assertEqual(login(self.c, totp_code=code).status_code, 200)
        self.assertEqual(login(self.c, totp_code=code).status_code, 401)  # 재사용 거부
        self.assertEqual(login(self.c, totp_code=codes[3]).status_code, 200)
        # 끄기: 비밀번호 + 코드 필요
        h = csrf(self.c)
        self.clock.t += 30
        r = self.c.post("/api/auth/totp/disable", json={"password": "bad-Password1", "code": totp(secret, self.clock())},
                        headers=h)
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/api/auth/totp/disable", json={"password": PW, "code": totp(secret, self.clock())},
                        headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(self.c.get("/api/auth/me").json()["totp_enabled"])

    def test_roles(self):
        self.store.create_user("viewer1", PW, "viewer", must_change_pw=False)
        self.store.create_user("analyst1", PW, "analyst", must_change_pw=False)
        login(self.c, "viewer1")
        h = csrf(self.c)
        self.assertEqual(self.c.get("/api/data").status_code, 200)
        self.assertEqual(self.c.post("/api/act", headers=h).status_code, 403)
        self.assertEqual(self.c.get("/api/users").status_code, 403)
        login(self.c, "analyst1")
        h = csrf(self.c)
        self.assertEqual(self.c.post("/api/act", headers=h).status_code, 200)
        self.assertEqual(self.c.get("/api/audit").status_code, 403)
        login(self.c, "admin")
        self.assertEqual(self.c.get("/api/users").status_code, 200)

    def test_user_management(self):
        login(self.c)
        h = csrf(self.c)
        me_id = self.store._user_by_name("admin")["id"]
        r = self.c.post("/api/users", json={"username": "bob", "password": "short", "role": "analyst"}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/api/users", json={"username": "bob", "password": "Bob-Temp-123", "role": "analyst"}, headers=h)
        self.assertEqual(r.status_code, 200)
        bob = r.json()["id"]
        self.assertEqual(self.c.post("/api/users", json={"username": "BOB", "password": "Bob-Temp-123"},
                                     headers=h).status_code, 400)
        users = {u["username"]: u for u in self.c.get("/api/users").json()}
        self.assertNotIn("pw_hash", users["bob"])
        self.assertTrue(users["bob"]["must_change_pw"])
        # 자기 자신 삭제/강등 불가, 마지막 관리자 보호
        self.assertEqual(self.c.delete(f"/api/users/{me_id}", headers=h).status_code, 400)
        self.assertEqual(self.c.patch(f"/api/users/{me_id}", json={"role": "viewer"}, headers=h).status_code, 400)
        with self.assertRaises(ValueError):
            self.store.update_user(me_id, role="viewer")
        with self.assertRaises(ValueError):
            self.store.delete_user(me_id)
        # bob 을 관리자로 → 이제 admin 강등 가능 (스토어 수준)
        self.assertEqual(self.c.patch(f"/api/users/{bob}", json={"role": "admin"}, headers=h).status_code, 200)
        self.store.update_user(bob, role="viewer")
        # 세션 강제 종료
        c2 = TestClient(self.c.app)
        self.store.set_password(bob, "Bob-Temp-456", must_change_pw=False)
        self.assertEqual(login(c2, "bob", "Bob-Temp-456").status_code, 200)
        self.assertEqual(c2.get("/api/data").status_code, 200)
        r = self.c.post(f"/api/users/{bob}/reset-sessions", headers=h)
        self.assertEqual(r.json()["revoked"], 1)
        self.assertEqual(c2.get("/api/data").status_code, 401)
        # 비활성화된 사용자는 로그인 불가
        self.assertEqual(self.c.patch(f"/api/users/{bob}", json={"disabled": True}, headers=h).status_code, 200)
        self.assertEqual(login(c2, "bob", "Bob-Temp-456").status_code, 401)
        self.assertEqual(self.c.delete(f"/api/users/{bob}", headers=h).status_code, 200)
        self.assertEqual(self.c.delete(f"/api/users/{bob}", headers=h).status_code, 404)

    def test_password_change_revokes_other_sessions(self):
        c2 = TestClient(self.c.app)
        login(c2)
        login(self.c)
        h = csrf(self.c)
        r = self.c.post("/api/auth/password", json={"current": "wrong-Pass-1", "new": "Another-Pass-9"}, headers=h)
        self.assertEqual(r.status_code, 400)
        r = self.c.post("/api/auth/password", json={"current": PW, "new": "Another-Pass-9"}, headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.c.get("/api/data").status_code, 200)
        self.assertEqual(c2.get("/api/data").status_code, 401)

    def test_audit(self):
        login(self.c, pw="wrong-password-1")
        login(self.c)
        h = csrf(self.c)
        self.c.post("/api/users", json={"username": "carol", "password": "Carol-Temp-1", "role": "viewer"}, headers=h)
        r = self.c.get("/api/audit").json()
        actions = [(a["action"], a["ok"]) for a in r["items"]]
        self.assertIn(("login", False), actions)
        self.assertIn(("login", True), actions)
        self.assertIn(("user.create", True), actions)
        self.assertGreaterEqual(r["total"], 3)
        r = self.c.get("/api/audit", params={"action": "login", "ok": "false"}).json()
        self.assertEqual(r["total"], 1)
        self.assertEqual(r["items"][0]["detail"]["reason"], "bad_credentials")
        r = self.c.get("/api/audit", params={"limit": 1, "offset": 1}).json()
        self.assertEqual(len(r["items"]), 1)
        # 통합용 도우미
        self.store.audit("admin", "127.0.0.1", "ips.block", "203.0.113.5", {"minutes": 60}, True)
        self.assertEqual(self.store.list_audit(action="ips.")["items"][0]["target"], "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
